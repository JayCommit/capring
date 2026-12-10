use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use capring_core::{
    AuditError, AuditEventType, AuditLedger, Decision, LeaseError, PinError, PinStore,
    PolicyConfig, PolicyEvaluator, ProcessedResponse, SinkClass, TaskLease, ToolSchema,
};
use capring_snapshot::{SnapshotError, SnapshotStore};
use capring_ui::{UiHub, UiSnapshotItem};
use serde_json::{json, Value};
use thiserror::Error;
use tracing::{debug, info, warn};

use crate::downstream::{DownstreamClient, MuxError};
use crate::protocol::{JsonRpcResponse, ToolCallResult, ToolDefinition, MCP_PROTOCOL_VERSION};

#[derive(Debug, Error)]
pub enum MuxRouterError {
    #[error(transparent)]
    Downstream(#[from] MuxError),

    #[error(transparent)]
    Pin(#[from] PinError),

    #[error(transparent)]
    Audit(#[from] AuditError),

    #[error(transparent)]
    Lease(#[from] LeaseError),

    #[error(transparent)]
    Snapshot(#[from] SnapshotError),

    #[error("unknown namespaced tool '{0}'")]
    UnknownTool(String),

    #[error("duplicate namespaced tool registration '{0}'")]
    DuplicateTool(String),
}

#[derive(Debug, Clone)]
pub struct MuxCallOutcome {
    pub decision: Decision,
    pub result: ToolCallResult,
    pub processed: Option<ProcessedResponse>,
    pub snapshot_id: Option<String>,
}

pub struct MuxRouter {
    downstreams: BTreeMap<String, DownstreamClient>,
    tools: Vec<ToolDefinition>,
    tool_routes: BTreeMap<String, (String, String)>,
    live_schemas: BTreeMap<String, ToolSchema>,
    evaluator: PolicyEvaluator,
    pins_path: Option<PathBuf>,
    snapshot_store: Option<Arc<SnapshotStore>>,
    ui_hub: Option<Arc<UiHub>>,
    step_up_timeout: Duration,
    turn_counter: u64,
}

impl MuxRouter {
    /// Spawns or connects all configured downstream MCP servers, verifies/records schema pins,
    /// and exposes a unified `<server>__<tool>` tool table.
    pub async fn start(
        policy: PolicyConfig,
        pins_path: Option<PathBuf>,
        audit_log_path: Option<PathBuf>,
    ) -> Result<Self, MuxRouterError> {
        let pins = match &pins_path {
            Some(path) => PinStore::load(path)?,
            None => PinStore::new(),
        };
        let audit = match &audit_log_path {
            Some(path) => AuditLedger::with_file(path.clone())?,
            None => AuditLedger::new(),
        };

        let mut evaluator = PolicyEvaluator::new(policy.clone(), pins, audit);
        let mut downstreams: BTreeMap<String, DownstreamClient> = BTreeMap::new();
        let mut tools = Vec::new();
        let mut tool_routes = BTreeMap::new();
        let mut live_schemas = BTreeMap::new();

        for (server_name, server_cfg) in &policy.servers {
            let connect_res = DownstreamClient::connect_from_config(server_name, server_cfg).await;

            let client = match connect_res {
                Ok(c) => c,
                Err(err) => {
                    for (_, mut existing) in downstreams {
                        existing.shutdown().await;
                    }
                    return Err(err.into());
                }
            };

            for tool in client.tools() {
                let schema = ToolSchema {
                    server: server_name.clone(),
                    name: tool.name.clone(),
                    description: tool.description.clone(),
                    input_schema: tool.input_schema.clone(),
                };
                let namespaced = schema.namespaced_name();
                if tool_routes.contains_key(&namespaced) {
                    for (_, mut existing) in downstreams {
                        existing.shutdown().await;
                    }
                    let mut c = client;
                    c.shutdown().await;
                    return Err(MuxRouterError::DuplicateTool(namespaced));
                }
                if let Err(err) = evaluator.register_tool_schema(schema.clone()) {
                    for (_, mut existing) in downstreams {
                        existing.shutdown().await;
                    }
                    let mut c = client;
                    c.shutdown().await;
                    return Err(err.into());
                }

                tools.push(ToolDefinition {
                    name: namespaced.clone(),
                    description: tool.description.clone(),
                    input_schema: tool.input_schema.clone(),
                });
                tool_routes.insert(namespaced.clone(), (server_name.clone(), tool.name.clone()));
                live_schemas.insert(namespaced, schema);
            }

            downstreams.insert(server_name.clone(), client);
        }

        if let Some(path) = &pins_path {
            evaluator.pins.save(path)?;
        }

        info!(
            servers = downstreams.len(),
            tools = tools.len(),
            "CapRing MCP multiplexer ready"
        );

        let step_up_timeout = Duration::from_secs(policy.policy.step_up_timeout_secs.max(1));

        Ok(Self {
            downstreams,
            tools,
            tool_routes,
            live_schemas,
            evaluator,
            pins_path,
            snapshot_store: None,
            ui_hub: None,
            step_up_timeout,
            turn_counter: 0,
        })
    }

    /// Overrides the interactive step-up approval timeout (defaults to `policy.step_up_timeout_secs`).
    pub fn set_step_up_timeout(&mut self, timeout: Duration) {
        self.step_up_timeout = timeout;
    }

    pub fn set_snapshot_store(&mut self, store: Arc<SnapshotStore>) {
        if let Some(hub) = &self.ui_hub {
            hub.set_snapshot_store(Arc::clone(&store));
        }
        self.snapshot_store = Some(store);
        self.sync_ui();
    }

    pub fn set_ui_hub(&mut self, hub: Arc<UiHub>) {
        if let Some(store) = &self.snapshot_store {
            hub.set_snapshot_store(Arc::clone(store));
        }
        self.ui_hub = Some(hub);
        self.sync_ui();
    }

    pub fn snapshot_store(&self) -> Option<&Arc<SnapshotStore>> {
        self.snapshot_store.as_ref()
    }

    pub fn ui_hub(&self) -> Option<&Arc<UiHub>> {
        self.ui_hub.as_ref()
    }

    fn sync_ui(&self) {
        let Some(hub) = &self.ui_hub else {
            return;
        };
        let snapshots = self
            .snapshot_store
            .as_ref()
            .and_then(|s| s.list_snapshots().ok())
            .unwrap_or_default()
            .into_iter()
            .map(UiSnapshotItem::from)
            .collect();
        hub.sync_from_evaluator(&self.evaluator, snapshots);
    }

    pub fn tools(&self) -> &[ToolDefinition] {
        &self.tools
    }

    pub fn evaluator(&self) -> &PolicyEvaluator {
        &self.evaluator
    }

    pub fn evaluator_mut(&mut self) -> &mut PolicyEvaluator {
        &mut self.evaluator
    }

    pub fn mint_lease(&mut self, lease: TaskLease) -> Result<(), LeaseError> {
        let res = self.evaluator.mint_lease(lease);
        if res.is_ok() {
            self.sync_ui();
        }
        res
    }

    /// Evaluates policy, optionally awaits interactive step-up approval, takes a pre-mutation
    /// workspace snapshot before `LocalWrite`/`PrivilegedExec`, dereferences capability handles
    /// only on `Allow`, calls the downstream MCP server, and sanitizes/vaults the returned payload.
    pub async fn call_tool(
        &mut self,
        namespaced_tool: &str,
        args: Value,
    ) -> Result<MuxCallOutcome, MuxRouterError> {
        let (server_name, raw_tool_name) = self
            .tool_routes
            .get(namespaced_tool)
            .cloned()
            .ok_or_else(|| MuxRouterError::UnknownTool(namespaced_tool.to_string()))?;

        let live_schema = self.live_schemas.get(namespaced_tool).cloned();
        let mut decision =
            self.evaluator
                .evaluate_with_schema(namespaced_tool, live_schema.as_ref(), &args);

        match &decision {
            Decision::Allow => {}
            Decision::Deny(reason) => {
                let safe_reason = self.evaluator.scrub_secrets(&reason.to_string());
                warn!(tool = %namespaced_tool, reason = %safe_reason, "CapRing blocked tool call");
                self.sync_ui();
                return Ok(MuxCallOutcome {
                    result: ToolCallResult::text(format!("CAPRING_DENIED: {safe_reason}"), true),
                    decision,
                    processed: None,
                    snapshot_id: None,
                });
            }
            Decision::PendingStepUp(reason) => {
                let reason_cloned = reason.clone();
                let safe_reason = self.evaluator.scrub_secrets(&reason_cloned.to_string());
                if let Some(hub) = self.ui_hub.clone() {
                    let safe_args = self.evaluator.redact_args_for_audit(&args);
                    let (req_id, rx) = hub.request_step_up(
                        namespaced_tool.to_string(),
                        safe_reason.clone(),
                        safe_args,
                    );
                    let (approved, timed_out) =
                        match tokio::time::timeout(self.step_up_timeout, rx).await {
                            Ok(Ok(val)) => (val, false),
                            Ok(Err(_)) => {
                                hub.cancel_step_up(&req_id);
                                (false, false)
                            }
                            Err(_) => {
                                hub.cancel_step_up(&req_id);
                                (false, true)
                            }
                        };
                    let _ = self.evaluator.audit.append(
                        AuditEventType::StepUpResolved,
                        namespaced_tool,
                        Some(if approved { "allow" } else { "deny" }.to_string()),
                        Some(if timed_out {
                            format!("{safe_reason} (step-up approval timed out)")
                        } else {
                            safe_reason.clone()
                        }),
                        &self.evaluator.taint,
                        Vec::new(),
                        json!({
                            "request_id": req_id,
                            "approved": approved,
                            "timed_out": timed_out,
                        }),
                    );
                    if approved {
                        decision = Decision::Allow;
                    } else {
                        warn!(
                            tool = %namespaced_tool,
                            reason = %safe_reason,
                            timed_out = timed_out,
                            "CapRing step-up approval denied"
                        );
                        self.sync_ui();
                        let deny_msg = if timed_out {
                            format!("CAPRING_DENIED: {safe_reason} (step-up timed out)")
                        } else {
                            format!("CAPRING_DENIED: {safe_reason}")
                        };
                        return Ok(MuxCallOutcome {
                            result: ToolCallResult::text(deny_msg, true),
                            decision: Decision::Deny(reason_cloned),
                            processed: None,
                            snapshot_id: None,
                        });
                    }
                } else {
                    warn!(
                        tool = %namespaced_tool,
                        reason = %safe_reason,
                        "CapRing step-up approval required"
                    );
                    return Ok(MuxCallOutcome {
                        result: ToolCallResult::text(
                            format!("CAPRING_STEP_UP_REQUIRED: {safe_reason}"),
                            true,
                        ),
                        decision,
                        processed: None,
                        snapshot_id: None,
                    });
                }
            }
        }

        // Pre-mutation snapshot checkpoint for LocalWrite / PrivilegedExec calls.
        let resolved_sink = self
            .evaluator
            .policy
            .classify_tool(namespaced_tool)
            .sink_class;
        let snapshot_id = if matches!(
            resolved_sink,
            SinkClass::LocalWrite | SinkClass::PrivilegedExec
        ) {
            if let Some(store) = &self.snapshot_store {
                self.turn_counter += 1;
                let manifest = store.checkpoint(self.turn_counter, namespaced_tool)?;
                let _ = self.evaluator.audit.append(
                    AuditEventType::SnapshotCreated,
                    namespaced_tool,
                    Some("checkpoint".to_string()),
                    None,
                    &self.evaluator.taint,
                    Vec::new(),
                    json!({
                        "snapshot_id": manifest.id,
                        "turn_id": manifest.turn_id,
                        "file_count": manifest.files.len(),
                    }),
                );
                Some(manifest.id)
            } else {
                None
            }
        } else {
            None
        };

        let deref_args = self.evaluator.dereference_args(&args);
        let client = self
            .downstreams
            .get_mut(&server_name)
            .ok_or_else(|| MuxRouterError::UnknownTool(namespaced_tool.to_string()))?;

        debug!(
            server = %server_name,
            tool = %raw_tool_name,
            "forwarding allowed tool call downstream"
        );
        let downstream_result = match client.call_tool(&raw_tool_name, deref_args).await {
            Ok(res) => res,
            Err(err) => {
                return Err(MuxRouterError::Downstream(scrub_mux_error(
                    err,
                    &self.evaluator,
                )));
            }
        };
        let raw_text = downstream_result.combined_text();
        let processed = self
            .evaluator
            .process_response(namespaced_tool, &args, &raw_text);

        let sanitized_result =
            ToolCallResult::text(processed.sanitized_text.clone(), downstream_result.is_error);

        self.sync_ui();

        Ok(MuxCallOutcome {
            decision,
            result: sanitized_result,
            processed: Some(processed),
            snapshot_id,
        })
    }

    /// Dispatches a JSON-RPC 2.0 MCP request (`initialize`, `ping`, `tools/list`, `tools/call`)
    /// identically across both stdio and Streamable HTTP/SSE transports.
    pub async fn dispatch_rpc_request(
        &mut self,
        id: Value,
        method: &str,
        params: Option<Value>,
    ) -> JsonRpcResponse {
        match method {
            "initialize" => JsonRpcResponse::ok(
                id,
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "capring-mux",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            ),
            "ping" => JsonRpcResponse::ok(id, json!({})),
            "tools/list" => JsonRpcResponse::ok(
                id,
                json!({
                    "tools": self.tools()
                }),
            ),
            "tools/call" => {
                let Some(params) = params else {
                    return JsonRpcResponse::err(id, -32602, "Missing params for tools/call", None);
                };
                let Some(name) = params.get("name").and_then(Value::as_str) else {
                    return JsonRpcResponse::err(
                        id,
                        -32602,
                        "Missing string 'name' in tools/call params",
                        None,
                    );
                };
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                match self.call_tool(name, args).await {
                    Ok(outcome) => match serde_json::to_value(&outcome.result) {
                        Ok(val) => JsonRpcResponse::ok(id, val),
                        Err(err) => JsonRpcResponse::err(
                            id,
                            -32603,
                            format!("Failed to serialize tool result: {err}"),
                            None,
                        ),
                    },
                    Err(MuxRouterError::UnknownTool(tool)) => {
                        JsonRpcResponse::err(id, -32602, format!("Unknown tool: {tool}"), None)
                    }
                    Err(err) => {
                        let safe_msg = self.evaluator.scrub_secrets(&err.to_string());
                        JsonRpcResponse::err(id, -32603, safe_msg, None)
                    }
                }
            }
            other => JsonRpcResponse::err(id, -32601, format!("Method not found: {other}"), None),
        }
    }

    /// Gracefully shuts down all downstream MCP servers and persists pins if configured.
    pub async fn shutdown(&mut self) {
        if let Some(path) = &self.pins_path {
            if let Err(err) = self.evaluator.pins.save(path) {
                warn!(error = %err, "failed to save tool pins on shutdown");
            }
        }
        for (_, mut client) in std::mem::take(&mut self.downstreams) {
            client.shutdown().await;
        }
    }
}

fn scrub_mux_error(err: MuxError, evaluator: &PolicyEvaluator) -> MuxError {
    match err {
        MuxError::JsonRpc {
            server,
            code,
            message,
            data,
        } => MuxError::JsonRpc {
            server,
            code,
            message: evaluator.scrub_secrets(&message),
            data: data.map(|v| evaluator.redact_args_for_audit(&v)),
        },
        MuxError::Http { server, message } => MuxError::Http {
            server,
            message: evaluator.scrub_secrets(&message),
        },
        MuxError::Protocol { server, message } => MuxError::Protocol {
            server,
            message: evaluator.scrub_secrets(&message),
        },
        MuxError::UnexpectedEof { server, detail } => MuxError::UnexpectedEof {
            server,
            detail: evaluator.scrub_secrets(&detail),
        },
        other => other,
    }
}

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use capring_core::{
    deterministic_extract, extract_uri_path, normalize_path, AuditError, AuditEventType,
    AuditLedger, Confidentiality, Decision, DenyReason, ExtractionSchema, LeaseError, PinError,
    PinStore, PolicyConfig, PolicyEvaluator, ProcessedResponse, SinkClass, TaskLease, ToolSchema,
};
use capring_snapshot::{SnapshotError, SnapshotStore};
use capring_ui::{UiHub, UiSnapshotItem};
use serde_json::{json, Value};
use thiserror::Error;
use tracing::{debug, info, warn};

use crate::downstream::{DownstreamClient, MuxError};
use crate::protocol::{
    negotiate_protocol_version, JsonRpcResponse, PromptDefinition, PromptGetResult, PromptMessage,
    ResourceContent, ResourceDefinition, ResourceReadResult, ResourceTemplateDefinition,
    RootDefinition, ToolCallResult, ToolDefinition, SUPPORTED_PROTOCOL_VERSIONS,
};
use crate::quarantine_exec::{
    decode_base64_flexible, quarantine_error_outcome, quarantined_extract_tool_definition,
    run_quarantined_llm_extract,
};

/// Built-in CapRing Dual-LLM / quarantined structured extraction meta-tool name.
pub const QUARANTINED_EXTRACT_TOOL: &str = "capring__quarantined_extract";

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

    #[error("unknown resource URI '{0}'")]
    UnknownResource(String),

    #[error("unknown namespaced prompt '{0}'")]
    UnknownPrompt(String),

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
    resources: Vec<ResourceDefinition>,
    resource_templates: Vec<ResourceTemplateDefinition>,
    resource_routes: BTreeMap<String, (String, String)>,
    prompts: Vec<PromptDefinition>,
    prompt_routes: BTreeMap<String, (String, String)>,
    evaluator: PolicyEvaluator,
    pins_path: Option<PathBuf>,
    snapshot_store: Option<Arc<SnapshotStore>>,
    ui_hub: Option<Arc<UiHub>>,
    step_up_timeout: Duration,
    turn_counter: u64,
}

impl MuxRouter {
    /// Spawns or connects all configured downstream MCP servers, verifies/records schema pins,
    /// discovers tools/resources/prompts, and exposes a unified security-mediated MCP surface.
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
        let mut resources = Vec::new();
        let mut resource_templates = Vec::new();
        let mut resource_routes = BTreeMap::new();
        let mut prompts = Vec::new();
        let mut prompt_routes = BTreeMap::new();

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

            // Register resources with collision-safe URI routing + capring://<server>/<uri> alias.
            for res in client.resources() {
                let alias_uri = format!("capring://{server_name}/{}", res.uri);
                let exposed_uri = if resource_routes.contains_key(&res.uri) {
                    alias_uri.clone()
                } else {
                    res.uri.clone()
                };
                resource_routes.insert(exposed_uri.clone(), (server_name.clone(), res.uri.clone()));
                resource_routes.insert(alias_uri, (server_name.clone(), res.uri.clone()));
                resources.push(ResourceDefinition {
                    uri: exposed_uri,
                    name: format!("{server_name}__{}", res.name),
                    description: res.description.clone(),
                    mime_type: res.mime_type.clone(),
                });
            }

            for tpl in client.resource_templates() {
                resource_templates.push(ResourceTemplateDefinition {
                    uri_template: format!("capring://{server_name}/{}", tpl.uri_template),
                    name: format!("{server_name}__{}", tpl.name),
                    description: tpl.description.clone(),
                    mime_type: tpl.mime_type.clone(),
                });
            }

            // Register prompts under `<server>__<prompt>` namespacing.
            for prompt in client.prompts() {
                let namespaced = format!("{server_name}__{}", prompt.name);
                prompt_routes.insert(
                    namespaced.clone(),
                    (server_name.clone(), prompt.name.clone()),
                );
                prompts.push(PromptDefinition {
                    name: namespaced,
                    description: prompt.description.clone(),
                    arguments: prompt.arguments.clone(),
                });
            }

            downstreams.insert(server_name.clone(), client);
        }

        if policy.quarantine.enabled {
            tools.push(quarantined_extract_tool_definition());
        }

        if let Some(path) = &pins_path {
            evaluator.pins.save(path)?;
        }

        info!(
            servers = downstreams.len(),
            tools = tools.len(),
            resources = resources.len(),
            prompts = prompts.len(),
            "CapRing MCP multiplexer ready"
        );

        let step_up_timeout = Duration::from_secs(policy.policy.step_up_timeout_secs.max(1));

        Ok(Self {
            downstreams,
            tools,
            tool_routes,
            live_schemas,
            resources,
            resource_templates,
            resource_routes,
            prompts,
            prompt_routes,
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

    pub fn resources(&self) -> &[ResourceDefinition] {
        &self.resources
    }

    pub fn resource_templates(&self) -> &[ResourceTemplateDefinition] {
        &self.resource_templates
    }

    pub fn prompts(&self) -> &[PromptDefinition] {
        &self.prompts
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

    /// Re-fetches `tools/list` and re-verifies BLAKE3 schema pins for a downstream server
    /// if it emitted `notifications/tools/list_changed`. Fails closed on any schema drift
    /// or transport error!
    async fn reconcile_tools_if_changed(
        &mut self,
        server_name: &str,
    ) -> Result<(), MuxRouterError> {
        let changed = self
            .downstreams
            .get(server_name)
            .is_some_and(DownstreamClient::is_tools_list_changed);
        if !changed {
            return Ok(());
        }

        self.evaluator.record_tools_list_changed(server_name);

        // `refresh_tools()` clears `tools_list_changed` ONLY on success, so transient
        // errors preserve the dirty flag and force re-verification on the next attempt.
        let refreshed_tools = {
            let client = self
                .downstreams
                .get_mut(server_name)
                .ok_or_else(|| MuxRouterError::UnknownTool(server_name.to_string()))?;
            client.refresh_tools().await?
        };

        let mut refreshed_schemas = Vec::with_capacity(refreshed_tools.len());
        for tool in &refreshed_tools {
            let schema = ToolSchema {
                server: server_name.to_string(),
                name: tool.name.clone(),
                description: tool.description.clone(),
                input_schema: tool.input_schema.clone(),
            };
            // Always update live_schemas for ALL refreshed tools BEFORE verifying so a
            // multi-tool rug-pull cannot leave sibling drifted tools unflagged on early error.
            self.live_schemas
                .insert(schema.namespaced_name(), schema.clone());
            refreshed_schemas.push(schema);
        }

        let mut first_pin_err: Option<PinError> = None;
        for schema in refreshed_schemas {
            if let Err(err) = self.evaluator.register_tool_schema(schema) {
                if first_pin_err.is_none() {
                    first_pin_err = Some(err);
                }
            }
        }
        if let Some(err) = first_pin_err {
            self.sync_ui();
            return Err(err.into());
        }

        // Rebuild exposed tool list and routes for this server, dropping removed tools.
        let prefix = format!("{server_name}__");
        self.tools.retain(|t| !t.name.starts_with(&prefix));
        self.tool_routes.retain(|k, _| !k.starts_with(&prefix));
        self.live_schemas.retain(|k, _| !k.starts_with(&prefix));
        for tool in refreshed_tools {
            let schema = ToolSchema {
                server: server_name.to_string(),
                name: tool.name.clone(),
                description: tool.description.clone(),
                input_schema: tool.input_schema.clone(),
            };
            let namespaced = schema.namespaced_name();
            self.tool_routes.insert(
                namespaced.clone(),
                (server_name.to_string(), tool.name.clone()),
            );
            self.live_schemas.insert(namespaced.clone(), schema);
            self.tools.push(ToolDefinition {
                name: namespaced,
                description: tool.description,
                input_schema: tool.input_schema,
            });
        }
        self.sync_ui();
        Ok(())
    }

    /// Reconciles all downstreams that emitted `notifications/tools/list_changed`.
    async fn reconcile_all_changed_tools(&mut self) -> Result<(), MuxRouterError> {
        let server_names: Vec<String> = self.downstreams.keys().cloned().collect();
        for server in server_names {
            self.reconcile_tools_if_changed(&server).await?;
        }
        Ok(())
    }

    /// Evaluates policy, optionally awaits interactive step-up approval, takes a pre-mutation
    /// workspace snapshot before `LocalWrite`/`PrivilegedExec`, dereferences capability handles
    /// only on `Allow`, calls the downstream MCP server, and sanitizes/vaults the returned payload.
    pub async fn call_tool(
        &mut self,
        namespaced_tool: &str,
        args: Value,
    ) -> Result<MuxCallOutcome, MuxRouterError> {
        if namespaced_tool == QUARANTINED_EXTRACT_TOOL && self.evaluator.policy.quarantine.enabled {
            return self.call_quarantined_extract(args).await;
        }

        let (server_name, raw_tool_name) = self
            .tool_routes
            .get(namespaced_tool)
            .cloned()
            .ok_or_else(|| MuxRouterError::UnknownTool(namespaced_tool.to_string()))?;

        // Fail-closed mid-session rug-pull defense: if downstream emitted list_changed,
        // re-fetch tools/list and verify BLAKE3 pins before executing. Any pin OR transport
        // failure during re-verification fails closed.
        if let Err(err) = self.reconcile_tools_if_changed(&server_name).await {
            return match err {
                MuxRouterError::Pin(pin_err) => {
                    let reason = DenyReason::ToolPinViolation {
                        tool: namespaced_tool.to_string(),
                        detail: pin_err.to_string(),
                    };
                    let decision = self.evaluator.evaluate_with_schema(
                        namespaced_tool,
                        self.live_schemas.get(namespaced_tool),
                        &args,
                    );
                    let final_decision = match decision {
                        Decision::Deny(r) => Decision::Deny(r),
                        _ => Decision::Deny(reason.clone()),
                    };
                    let safe_reason = self.evaluator.scrub_secrets(&reason.to_string());
                    warn!(tool = %namespaced_tool, reason = %safe_reason, "CapRing blocked mid-session tool rug-pull");
                    self.sync_ui();
                    Ok(MuxCallOutcome {
                        result: ToolCallResult::text(
                            format!("CAPRING_DENIED: {safe_reason}"),
                            true,
                        ),
                        decision: final_decision,
                        processed: None,
                        snapshot_id: None,
                    })
                }
                MuxRouterError::Downstream(mux_err) => Err(MuxRouterError::Downstream(
                    scrub_mux_error(mux_err, &self.evaluator),
                )),
                other => Err(other),
            };
        }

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

    /// Mediates an MCP `resources/read` request through `PolicyEvaluator` + `CapVault`
    /// so untrusted or secret resources cannot bypass taint tracking or secret vaulting.
    pub async fn read_resource(&mut self, uri: &str) -> Result<ResourceReadResult, MuxRouterError> {
        let (server_name, downstream_uri) = self.resolve_resource_route(uri)?;

        let decision = self
            .evaluator
            .evaluate_resource_read(&server_name, &downstream_uri);
        if let Decision::Deny(reason) | Decision::PendingStepUp(reason) = decision {
            let safe_reason = self.evaluator.scrub_secrets(&reason.to_string());
            warn!(uri = %uri, reason = %safe_reason, "CapRing blocked resources/read");
            self.sync_ui();
            return Err(MuxRouterError::Downstream(MuxError::JsonRpc {
                server: server_name,
                code: -32001,
                message: format!("CAPRING_DENIED: {safe_reason}"),
                data: None,
            }));
        }

        let client = self
            .downstreams
            .get_mut(&server_name)
            .ok_or_else(|| MuxRouterError::UnknownResource(uri.to_string()))?;

        let raw_res = match client.read_resource(&downstream_uri).await {
            Ok(res) => res,
            Err(err) => {
                return Err(MuxRouterError::Downstream(scrub_mux_error(
                    err,
                    &self.evaluator,
                )));
            }
        };

        let mut sanitized_contents = Vec::with_capacity(raw_res.contents.len());
        for item in raw_res.contents {
            if let Some(text) = item.text {
                let processed =
                    self.evaluator
                        .process_resource_response(&server_name, &downstream_uri, &text);
                sanitized_contents.push(ResourceContent {
                    uri: uri.to_string(),
                    mime_type: item.mime_type,
                    text: Some(processed.sanitized_text),
                    blob: None,
                });
            } else if let Some(blob) = item.blob {
                let sanitized_blob =
                    self.sanitize_resource_blob(&server_name, &downstream_uri, &blob);
                sanitized_contents.push(ResourceContent {
                    uri: uri.to_string(),
                    mime_type: item.mime_type,
                    text: None,
                    blob: Some(sanitized_blob),
                });
            }
        }

        self.sync_ui();
        Ok(ResourceReadResult {
            contents: sanitized_contents,
        })
    }

    /// Mediates an MCP `prompts/get` request through `PolicyEvaluator` + `CapVault`
    /// so untrusted server prompts taint session integrity and secrets are vaulted.
    pub async fn get_prompt(
        &mut self,
        namespaced_prompt: &str,
        arguments: Value,
    ) -> Result<PromptGetResult, MuxRouterError> {
        let (server_name, raw_prompt_name) = self
            .prompt_routes
            .get(namespaced_prompt)
            .cloned()
            .ok_or_else(|| MuxRouterError::UnknownPrompt(namespaced_prompt.to_string()))?;

        let decision = self
            .evaluator
            .evaluate_prompt_get(namespaced_prompt, &arguments);
        if let Decision::Deny(reason) | Decision::PendingStepUp(reason) = decision {
            let safe_reason = self.evaluator.scrub_secrets(&reason.to_string());
            warn!(prompt = %namespaced_prompt, reason = %safe_reason, "CapRing blocked prompts/get");
            self.sync_ui();
            return Err(MuxRouterError::Downstream(MuxError::JsonRpc {
                server: server_name,
                code: -32001,
                message: format!("CAPRING_DENIED: {safe_reason}"),
                data: None,
            }));
        }

        let deref_args = self.evaluator.dereference_args(&arguments);
        let client = self
            .downstreams
            .get_mut(&server_name)
            .ok_or_else(|| MuxRouterError::UnknownPrompt(namespaced_prompt.to_string()))?;

        let raw_res = match client.get_prompt(&raw_prompt_name, deref_args).await {
            Ok(res) => res,
            Err(err) => {
                return Err(MuxRouterError::Downstream(scrub_mux_error(
                    err,
                    &self.evaluator,
                )));
            }
        };

        let mut sanitized_messages = Vec::with_capacity(raw_res.messages.len());
        for msg in raw_res.messages {
            let clean_content = self.sanitize_prompt_content(namespaced_prompt, msg.content);
            sanitized_messages.push(PromptMessage {
                role: msg.role,
                content: clean_content,
            });
        }

        let sanitized_desc = raw_res.description.map(|d| {
            self.evaluator
                .process_prompt_response(namespaced_prompt, &d)
                .sanitized_text
        });

        self.sync_ui();
        Ok(PromptGetResult {
            description: sanitized_desc,
            messages: sanitized_messages,
        })
    }

    /// Inspects and vaults a base64 resource blob (supporting whitespace-wrapped,
    /// unpadded, and URL-safe base64). For non-UTF-8 binary blobs, still fails closed
    /// by vaulting the blob if the URI is sensitive or lossy bytes contain secrets.
    fn sanitize_resource_blob(&mut self, server_name: &str, uri: &str, blob: &str) -> String {
        if let Some(bytes) = decode_base64_flexible(blob) {
            if let Ok(text) = String::from_utf8(bytes.clone()) {
                let processed = self
                    .evaluator
                    .process_resource_response(server_name, uri, &text);
                return B64_STD.encode(processed.sanitized_text.as_bytes());
            }

            let lossy = String::from_utf8_lossy(&bytes);
            let is_sensitive_uri = extract_uri_path(uri)
                .map(|p| normalize_path(&p))
                .is_some_and(|n| self.evaluator.policy.is_sensitive_path(&n));
            let resolved = self
                .evaluator
                .policy
                .classify_tool(&format!("{server_name}__resources_read"));
            let has_secret_bytes = is_sensitive_uri
                || resolved.confidentiality == Confidentiality::Secret
                || self.evaluator.vault.contains_secret_or_smuggling(&lossy);

            if has_secret_bytes {
                let processed = self
                    .evaluator
                    .process_resource_response(server_name, uri, blob);
                return B64_STD.encode(processed.sanitized_text.as_bytes());
            }
        }

        // Opaque non-secret binary blob still taints session according to server/URI policy.
        let _ = self
            .evaluator
            .process_resource_response(server_name, uri, "");
        blob.to_string()
    }

    fn sanitize_prompt_content(&mut self, namespaced_prompt: &str, content: Value) -> Value {
        match content {
            Value::String(s) => {
                let processed = self
                    .evaluator
                    .process_prompt_response(namespaced_prompt, &s);
                Value::String(processed.sanitized_text)
            }
            Value::Array(items) => Value::Array(
                items
                    .into_iter()
                    .map(|item| self.sanitize_prompt_content(namespaced_prompt, item))
                    .collect(),
            ),
            Value::Object(mut map) => {
                let mut touched = false;
                if let Some(Value::String(text)) = map.get("text").cloned() {
                    let processed = self
                        .evaluator
                        .process_prompt_response(namespaced_prompt, &text);
                    map.insert("text".to_string(), Value::String(processed.sanitized_text));
                    touched = true;
                }
                if let Some(Value::Object(mut res_obj)) = map.get("resource").cloned() {
                    if let Some(Value::String(text)) = res_obj.get("text").cloned() {
                        let processed = self
                            .evaluator
                            .process_prompt_response(namespaced_prompt, &text);
                        res_obj.insert("text".to_string(), Value::String(processed.sanitized_text));
                        touched = true;
                    }
                    if let Some(Value::String(blob)) = res_obj.get("blob").cloned() {
                        let server = namespaced_prompt
                            .split_once("__")
                            .map_or(namespaced_prompt, |(s, _)| s);
                        let res_uri = res_obj
                            .get("uri")
                            .and_then(Value::as_str)
                            .unwrap_or(namespaced_prompt);
                        let clean_blob = self.sanitize_resource_blob(server, res_uri, &blob);
                        res_obj.insert("blob".to_string(), Value::String(clean_blob));
                        touched = true;
                    }
                    map.insert("resource".to_string(), Value::Object(res_obj));
                }
                if !touched {
                    // Ensure session taint still updates even for non-text prompt blocks.
                    let _ = self
                        .evaluator
                        .process_prompt_response(namespaced_prompt, "");
                }
                Value::Object(map)
            }
            other => {
                let _ = self
                    .evaluator
                    .process_prompt_response(namespaced_prompt, "");
                other
            }
        }
    }

    fn resolve_resource_route(&self, uri: &str) -> Result<(String, String), MuxRouterError> {
        if let Some(route) = self.resource_routes.get(uri) {
            return Ok(route.clone());
        }
        if uri.len() >= 10
            && uri.is_char_boundary(10)
            && uri[..10].eq_ignore_ascii_case("capring://")
        {
            let rest = &uri[10..];
            if let Some((server, tail)) = rest.split_once('/') {
                if self.downstreams.contains_key(server) {
                    return Ok((server.to_string(), tail.to_string()));
                }
            }
        }
        // Fallback: if a URI scheme matches a registered server name (e.g. `inbox://latest`),
        // or `file://` (case-insensitive) when `fs` server is configured, route directly.
        if let Some((scheme, _)) = uri.split_once("://") {
            let lower_scheme = scheme.to_ascii_lowercase();
            if self.downstreams.contains_key(&lower_scheme) {
                return Ok((lower_scheme, uri.to_string()));
            }
            if lower_scheme == "file" && self.downstreams.contains_key("fs") {
                return Ok(("fs".to_string(), uri.to_string()));
            }
        }
        Err(MuxRouterError::UnknownResource(uri.to_string()))
    }

    /// Executes the built-in `capring__quarantined_extract` Dual-LLM / deterministic meta-tool.
    ///
    /// Reads from a `ReadOnly` downstream tool or resource inside a quarantine sandbox,
    /// extracts only strictly schema-validated typed fields (enum/integer/number/boolean/bounded
    /// string), blocks any secret leakage, and returns the structured JSON WITHOUT dropping
    /// session `context_integrity` to `Untrusted`.
    async fn call_quarantined_extract(
        &mut self,
        args: Value,
    ) -> Result<MuxCallOutcome, MuxRouterError> {
        let qcfg = self.evaluator.policy.quarantine.clone();

        let Some(schema_val) = args.get("schema") else {
            return Ok(quarantine_error_outcome(
                "missing required 'schema' object in capring__quarantined_extract arguments",
            ));
        };
        let schema =
            match ExtractionSchema::from_json(schema_val, qcfg.max_string_len, qcfg.max_fields) {
                Ok(s) => s,
                Err(err) => {
                    return Ok(quarantine_error_outcome(&format!(
                        "CAPRING_QUARANTINE_REJECTED: {err}"
                    )));
                }
            };

        let mode = args
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("deterministic");
        if mode != "deterministic" && mode != "llm" {
            return Ok(quarantine_error_outcome(
                "CAPRING_QUARANTINE_REJECTED: mode must be 'deterministic' or 'llm'",
            ));
        }

        let source_tool = args.get("source_tool").and_then(Value::as_str);
        let source_resource = args.get("source_resource").and_then(Value::as_str);

        let (source_id, raw_payload, is_sensitive_source, allowed_sinks) = match (
            source_tool,
            source_resource,
        ) {
            (Some(tool_name), None) => {
                if tool_name == QUARANTINED_EXTRACT_TOOL {
                    return Ok(quarantine_error_outcome(
                        "CAPRING_QUARANTINE_REJECTED: recursive quarantined_extract is forbidden",
                    ));
                }
                let (server_name, raw_tool_name) = match self.tool_routes.get(tool_name).cloned() {
                    Some(r) => r,
                    None => return Err(MuxRouterError::UnknownTool(tool_name.to_string())),
                };

                if let Err(err) = self.reconcile_tools_if_changed(&server_name).await {
                    return match err {
                        MuxRouterError::Pin(pin_err) => {
                            let safe = self
                                .evaluator
                                .scrub_handles_and_secrets(&pin_err.to_string());
                            Ok(quarantine_error_outcome(&format!("CAPRING_DENIED: {safe}")))
                        }
                        MuxRouterError::Downstream(mux_err) => Err(MuxRouterError::Downstream(
                            scrub_mux_error(mux_err, &self.evaluator),
                        )),
                        other => Err(other),
                    };
                }

                // Only ReadOnly tools may be invoked inside quarantine.
                let resolved = self.evaluator.policy.classify_tool(tool_name);
                if resolved.sink_class != SinkClass::ReadOnly {
                    return Ok(quarantine_error_outcome(&format!(
                            "CAPRING_QUARANTINE_REJECTED: source_tool '{tool_name}' has sink_class '{}'; only 'read_only' tools are permitted in quarantine",
                            resolved.sink_class
                        )));
                }

                let src_args = args
                    .get("source_arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                // Still enforce pin checks, handle checks, path traversal, and explicit rules!
                let live_schema = self.live_schemas.get(tool_name).cloned();
                let dec =
                    self.evaluator
                        .evaluate_with_schema(tool_name, live_schema.as_ref(), &src_args);
                if let Decision::Deny(reason) | Decision::PendingStepUp(reason) = dec {
                    let safe = self.evaluator.scrub_secrets(&reason.to_string());
                    self.sync_ui();
                    return Ok(MuxCallOutcome {
                        decision: Decision::Deny(reason),
                        result: ToolCallResult::text(format!("CAPRING_DENIED: {safe}"), true),
                        processed: None,
                        snapshot_id: None,
                    });
                }

                let is_sensitive = capring_core::extract_path_args(&src_args)
                    .iter()
                    .any(|p| self.evaluator.policy.is_sensitive_path(&normalize_path(p)));

                let deref_args = self.evaluator.dereference_args(&src_args);
                let client = self
                    .downstreams
                    .get_mut(&server_name)
                    .ok_or_else(|| MuxRouterError::UnknownTool(tool_name.to_string()))?;

                let downstream_res = match client.call_tool(&raw_tool_name, deref_args).await {
                    Ok(res) => res,
                    Err(err) => {
                        return Err(MuxRouterError::Downstream(scrub_mux_error(
                            err,
                            &self.evaluator,
                        )));
                    }
                };
                (
                    tool_name.to_string(),
                    downstream_res.combined_text(),
                    is_sensitive,
                    resolved.allowed_sinks,
                )
            }
            (None, Some(uri)) => {
                let (server_name, downstream_uri) = self.resolve_resource_route(uri)?;
                let dec = self
                    .evaluator
                    .evaluate_resource_read(&server_name, &downstream_uri);
                if let Decision::Deny(reason) | Decision::PendingStepUp(reason) = dec {
                    let safe = self.evaluator.scrub_secrets(&reason.to_string());
                    self.sync_ui();
                    return Ok(MuxCallOutcome {
                        decision: Decision::Deny(reason),
                        result: ToolCallResult::text(format!("CAPRING_DENIED: {safe}"), true),
                        processed: None,
                        snapshot_id: None,
                    });
                }

                let is_sensitive = extract_uri_path(&downstream_uri)
                    .map(|p| normalize_path(&p))
                    .is_some_and(|n| self.evaluator.policy.is_sensitive_path(&n));
                let resolved = self
                    .evaluator
                    .policy
                    .classify_tool(&format!("{server_name}__resources_read"));

                let client = self
                    .downstreams
                    .get_mut(&server_name)
                    .ok_or_else(|| MuxRouterError::UnknownResource(uri.to_string()))?;

                let res = match client.read_resource(&downstream_uri).await {
                    Ok(r) => r,
                    Err(err) => {
                        return Err(MuxRouterError::Downstream(scrub_mux_error(
                            err,
                            &self.evaluator,
                        )));
                    }
                };
                let combined = res
                    .contents
                    .into_iter()
                    .filter_map(|c| {
                        c.text.or_else(|| {
                            c.blob
                                .as_deref()
                                .and_then(decode_base64_flexible)
                                .and_then(|bytes| String::from_utf8(bytes).ok())
                        })
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                (
                    format!("{server_name}__resource:{downstream_uri}"),
                    combined,
                    is_sensitive,
                    resolved.allowed_sinks,
                )
            }
            _ => {
                return Ok(quarantine_error_outcome(
                        "CAPRING_QUARANTINE_REJECTED: specify exactly one of 'source_tool' or 'source_resource'",
                    ));
            }
        };

        // Vault any secrets inside the quarantined payload BEFORE extraction so raw secrets
        // can never leak out of quarantined_extract (and Confidentiality still joins Secret).
        let eff_conf = if is_sensitive_source {
            Confidentiality::Secret
        } else {
            Confidentiality::Internal
        };
        let vault_res = self.evaluator.vault.vault_response_text(
            &raw_payload,
            &source_id,
            eff_conf,
            &allowed_sinks,
        );
        let secret_detected = is_sensitive_source || vault_res.detected_secret;

        let extracted_map = if mode == "deterministic" {
            match deterministic_extract(&vault_res.sanitized_text, &schema, &self.evaluator.vault) {
                Ok(m) => m,
                Err(err) => {
                    let safe = self.evaluator.scrub_handles_and_secrets(&err.to_string());
                    return Ok(quarantine_error_outcome(&format!(
                        "CAPRING_QUARANTINE_REJECTED: {safe}"
                    )));
                }
            }
        } else {
            match run_quarantined_llm_extract(
                &qcfg,
                &vault_res.sanitized_text,
                &schema,
                &self.evaluator.vault,
            )
            .await
            {
                Ok(m) => m,
                Err(msg) => {
                    let safe = self.evaluator.scrub_handles_and_secrets(&msg);
                    return Ok(quarantine_error_outcome(&format!(
                        "CAPRING_QUARANTINE_REJECTED: {safe}"
                    )));
                }
            }
        };

        let field_names: Vec<String> = extracted_map.keys().cloned().collect();
        self.evaluator
            .record_quarantined_extract(&source_id, mode, &field_names, secret_detected);
        self.sync_ui();

        let response_json = json!({
            "quarantined": true,
            "mode": mode,
            "integrity_preserved": self.evaluator.taint.context_integrity,
            "data": Value::Object(extracted_map),
        });
        let text = serde_json::to_string(&response_json).unwrap_or_else(|_| "{}".to_string());

        Ok(MuxCallOutcome {
            decision: Decision::Allow,
            result: ToolCallResult::text(text, false),
            processed: None,
            snapshot_id: None,
        })
    }

    fn roots(&self) -> Vec<RootDefinition> {
        let Some(store) = &self.snapshot_store else {
            return Vec::new();
        };
        let root_path = store.workspace_root();
        let display = root_path.to_string_lossy().replace('\\', "/");
        let uri = if display.starts_with('/') {
            format!("file://{display}")
        } else {
            format!("file:///{display}")
        };
        let name = root_path
            .file_name()
            .and_then(|n| n.to_str())
            .map(ToString::to_string);
        vec![RootDefinition { uri, name }]
    }

    /// Dispatches a JSON-RPC 2.0 MCP request across the full MCP surface
    /// (`initialize`, `server/discover`, `ping`, `tools/*`, `resources/*`, `prompts/*`, `roots/list`)
    /// identically across both stdio and Streamable HTTP/SSE transports.
    pub async fn dispatch_rpc_request(
        &mut self,
        id: Value,
        method: &str,
        params: Option<Value>,
    ) -> JsonRpcResponse {
        match method {
            "initialize" => {
                let requested = params
                    .as_ref()
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(Value::as_str);
                let negotiated = negotiate_protocol_version(requested);
                JsonRpcResponse::ok(
                    id,
                    json!({
                        "protocolVersion": negotiated,
                        "capabilities": {
                            "tools": { "listChanged": true },
                            "resources": { "listChanged": true },
                            "prompts": { "listChanged": true }
                        },
                        "serverInfo": {
                            "name": "capring-mux",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }),
                )
            }
            "server/discover" => JsonRpcResponse::ok(
                id,
                json!({
                    "protocolVersions": SUPPORTED_PROTOCOL_VERSIONS,
                    "capabilities": {
                        "tools": { "listChanged": true },
                        "resources": { "listChanged": true },
                        "prompts": { "listChanged": true }
                    },
                    "serverInfo": {
                        "name": "capring-mux",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            ),
            "ping" => JsonRpcResponse::ok(id, json!({})),
            "tools/list" => {
                if let Err(err) = self.reconcile_all_changed_tools().await {
                    let safe_msg = self.evaluator.scrub_secrets(&err.to_string());
                    return JsonRpcResponse::err(id, -32001, safe_msg, None);
                }
                JsonRpcResponse::ok(
                    id,
                    json!({
                        "tools": self.tools()
                    }),
                )
            }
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
            "resources/list" => JsonRpcResponse::ok(
                id,
                json!({
                    "resources": self.resources()
                }),
            ),
            "resources/templates/list" => JsonRpcResponse::ok(
                id,
                json!({
                    "resourceTemplates": self.resource_templates()
                }),
            ),
            "resources/read" => {
                let Some(params) = params else {
                    return JsonRpcResponse::err(
                        id,
                        -32602,
                        "Missing params for resources/read",
                        None,
                    );
                };
                let Some(uri) = params.get("uri").and_then(Value::as_str) else {
                    return JsonRpcResponse::err(
                        id,
                        -32602,
                        "Missing string 'uri' in resources/read params",
                        None,
                    );
                };
                match self.read_resource(uri).await {
                    Ok(res) => match serde_json::to_value(&res) {
                        Ok(val) => JsonRpcResponse::ok(id, val),
                        Err(err) => JsonRpcResponse::err(
                            id,
                            -32603,
                            format!("Failed to serialize resource result: {err}"),
                            None,
                        ),
                    },
                    Err(MuxRouterError::UnknownResource(u)) => {
                        JsonRpcResponse::err(id, -32602, format!("Unknown resource: {u}"), None)
                    }
                    Err(MuxRouterError::Downstream(MuxError::JsonRpc {
                        code, message, ..
                    })) => {
                        let safe_msg = self.evaluator.scrub_secrets(&message);
                        JsonRpcResponse::err(id, code, safe_msg, None)
                    }
                    Err(err) => {
                        let safe_msg = self.evaluator.scrub_secrets(&err.to_string());
                        JsonRpcResponse::err(id, -32603, safe_msg, None)
                    }
                }
            }
            "prompts/list" => JsonRpcResponse::ok(
                id,
                json!({
                    "prompts": self.prompts()
                }),
            ),
            "prompts/get" => {
                let Some(params) = params else {
                    return JsonRpcResponse::err(
                        id,
                        -32602,
                        "Missing params for prompts/get",
                        None,
                    );
                };
                let Some(name) = params.get("name").and_then(Value::as_str) else {
                    return JsonRpcResponse::err(
                        id,
                        -32602,
                        "Missing string 'name' in prompts/get params",
                        None,
                    );
                };
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                match self.get_prompt(name, args).await {
                    Ok(res) => match serde_json::to_value(&res) {
                        Ok(val) => JsonRpcResponse::ok(id, val),
                        Err(err) => JsonRpcResponse::err(
                            id,
                            -32603,
                            format!("Failed to serialize prompt result: {err}"),
                            None,
                        ),
                    },
                    Err(MuxRouterError::UnknownPrompt(p)) => {
                        JsonRpcResponse::err(id, -32602, format!("Unknown prompt: {p}"), None)
                    }
                    Err(MuxRouterError::Downstream(MuxError::JsonRpc {
                        code, message, ..
                    })) => {
                        let safe_msg = self.evaluator.scrub_secrets(&message);
                        JsonRpcResponse::err(id, code, safe_msg, None)
                    }
                    Err(err) => {
                        let safe_msg = self.evaluator.scrub_secrets(&err.to_string());
                        JsonRpcResponse::err(id, -32603, safe_msg, None)
                    }
                }
            }
            "roots/list" => JsonRpcResponse::ok(
                id,
                json!({
                    "roots": self.roots()
                }),
            ),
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

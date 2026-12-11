use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::Duration;

use capring_core::ServerConfig;
use serde::Deserialize;
use serde_json::{json, Value};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tracing::{debug, warn};

const MAX_DOWNSTREAM_LINE_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_DOWNSTREAM_TIMEOUT: Duration = Duration::from_secs(60);

use crate::http_client::HttpDownstreamClient;

use crate::protocol::{
    JsonRpcRequest, JsonRpcResponse, PromptDefinition, PromptGetResult, ResourceDefinition,
    ResourceReadResult, ResourceTemplateDefinition, ToolCallResult, ToolDefinition,
    JSONRPC_VERSION, MCP_PROTOCOL_VERSION,
};

#[derive(Debug, Error)]
pub enum MuxError {
    #[error("failed to spawn downstream MCP server '{server}': {source}")]
    SpawnFailed {
        server: String,
        #[source]
        source: std::io::Error,
    },

    #[error("downstream MCP server '{server}' missing {pipe} pipe")]
    MissingPipe { server: String, pipe: &'static str },

    #[error("downstream MCP server '{server}' closed stdout unexpectedly ({detail})")]
    UnexpectedEof { server: String, detail: String },

    #[error("downstream MCP server '{server}' I/O error: {source}")]
    Io {
        server: String,
        #[source]
        source: std::io::Error,
    },

    #[error("downstream MCP server '{server}' JSON error: {source}")]
    Json {
        server: String,
        #[source]
        source: serde_json::Error,
    },

    #[error("downstream MCP server '{server}' protocol error: {message}")]
    Protocol { server: String, message: String },

    #[error("downstream MCP server '{server}' returned JSON-RPC error {code}: {message}")]
    JsonRpc {
        server: String,
        code: i64,
        message: String,
        data: Option<Value>,
    },

    #[error("downstream MCP server '{server}' HTTP error: {message}")]
    Http { server: String, message: String },

    #[error("downstream MCP server '{server}' response exceeded {limit} byte limit")]
    PayloadTooLarge { server: String, limit: usize },

    #[error("downstream MCP server '{server}' timed out waiting for '{method}' response")]
    Timeout { server: String, method: String },

    #[error("downstream MCP server '{server}' is already shut down")]
    Closed { server: String },
}

#[derive(Debug, Deserialize)]
struct ToolsListResult {
    tools: Vec<ToolDefinition>,
}

#[derive(Debug, Deserialize)]
struct ResourcesListResult {
    #[serde(default)]
    resources: Vec<ResourceDefinition>,
}

#[derive(Debug, Deserialize)]
struct ResourceTemplatesListResult {
    #[serde(default, rename = "resourceTemplates")]
    resource_templates: Vec<ResourceTemplateDefinition>,
}

#[derive(Debug, Deserialize)]
struct PromptsListResult {
    #[serde(default)]
    prompts: Vec<PromptDefinition>,
}

enum Transport {
    Stdio {
        child: Box<Child>,
        stdin: Option<ChildStdin>,
        stdout: BufReader<ChildStdout>,
        next_id: u64,
    },
    Http(HttpDownstreamClient),
}

pub struct DownstreamClient {
    server_name: String,
    tools: Vec<ToolDefinition>,
    resources: Vec<ResourceDefinition>,
    resource_templates: Vec<ResourceTemplateDefinition>,
    prompts: Vec<PromptDefinition>,
    tools_list_changed: bool,
    transport: Transport,
}

impl DownstreamClient {
    pub async fn spawn(
        server_name: &str,
        command: &str,
        args: &[String],
        env: &BTreeMap<String, String>,
    ) -> Result<Self, MuxError> {
        let mut cmd = Command::new(command);
        cmd.args(args)
            .envs(env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|source| MuxError::SpawnFailed {
            server: server_name.to_string(),
            source,
        })?;

        let stdin = child.stdin.take().ok_or_else(|| MuxError::MissingPipe {
            server: server_name.to_string(),
            pipe: "stdin",
        })?;
        let stdout = child.stdout.take().ok_or_else(|| MuxError::MissingPipe {
            server: server_name.to_string(),
            pipe: "stdout",
        })?;

        let mut client = Self {
            server_name: server_name.to_string(),
            tools: Vec::new(),
            resources: Vec::new(),
            resource_templates: Vec::new(),
            prompts: Vec::new(),
            tools_list_changed: false,
            transport: Transport::Stdio {
                child: Box::new(child),
                stdin: Some(stdin),
                stdout: BufReader::new(stdout),
                next_id: 1,
            },
        };

        if let Err(err) = client.initialize_stdio_handshake().await {
            client.shutdown().await;
            return Err(err);
        }

        Ok(client)
    }

    pub async fn connect_http(server_name: &str, url: &str) -> Result<Self, MuxError> {
        let http = HttpDownstreamClient::connect(server_name, url).await?;
        let tools = http.tools().to_vec();
        let resources = http.resources().to_vec();
        let resource_templates = http.resource_templates().to_vec();
        let prompts = http.prompts().to_vec();
        Ok(Self {
            server_name: http.server_name().to_string(),
            tools,
            resources,
            resource_templates,
            prompts,
            tools_list_changed: false,
            transport: Transport::Http(http),
        })
    }

    /// Connects to a downstream MCP server from a [`ServerConfig`] (HTTP URL or stdio child).
    pub async fn connect_from_config(
        server_name: &str,
        cfg: &ServerConfig,
    ) -> Result<Self, MuxError> {
        if let Some(url) = cfg.url.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
            Self::connect_http(server_name, url).await
        } else if !cfg.command.trim().is_empty() {
            Self::spawn(server_name, &cfg.command, &cfg.args, &cfg.env).await
        } else {
            Err(MuxError::Protocol {
                server: server_name.to_string(),
                message: "server configuration missing both 'command' and 'url'".to_string(),
            })
        }
    }

    async fn initialize_stdio_handshake(&mut self) -> Result<(), MuxError> {
        let init_params = json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": "capring-mux",
                "version": env!("CARGO_PKG_VERSION")
            }
        });

        let init_result = self
            .send_stdio_request("initialize", Some(init_params))
            .await?;
        let caps = init_result
            .get("capabilities")
            .cloned()
            .unwrap_or(Value::Null);

        self.send_stdio_notification("notifications/initialized", None)
            .await?;

        let tools_result = self
            .send_stdio_request("tools/list", Some(json!({})))
            .await?;

        let parsed: ToolsListResult =
            serde_json::from_value(tools_result).map_err(|source| MuxError::Json {
                server: self.server_name.clone(),
                source,
            })?;
        self.tools = parsed.tools;

        if caps.get("resources").is_some() {
            if let Ok(res_val) = self
                .send_stdio_request("resources/list", Some(json!({})))
                .await
            {
                if let Ok(parsed_res) = serde_json::from_value::<ResourcesListResult>(res_val) {
                    self.resources = parsed_res.resources;
                }
            }
            if let Ok(tpl_val) = self
                .send_stdio_request("resources/templates/list", Some(json!({})))
                .await
            {
                if let Ok(parsed_tpl) =
                    serde_json::from_value::<ResourceTemplatesListResult>(tpl_val)
                {
                    self.resource_templates = parsed_tpl.resource_templates;
                }
            }
        }

        if caps.get("prompts").is_some() {
            if let Ok(pr_val) = self
                .send_stdio_request("prompts/list", Some(json!({})))
                .await
            {
                if let Ok(parsed_pr) = serde_json::from_value::<PromptsListResult>(pr_val) {
                    self.prompts = parsed_pr.prompts;
                }
            }
        }

        debug!(
            server = %self.server_name,
            tool_count = self.tools.len(),
            resource_count = self.resources.len(),
            prompt_count = self.prompts.len(),
            "downstream MCP server initialized"
        );
        Ok(())
    }

    pub fn server_name(&self) -> &str {
        &self.server_name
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

    /// Returns `true` if this downstream emitted `notifications/tools/list_changed`
    /// since the last successful `refresh_tools()` call.
    pub fn is_tools_list_changed(&self) -> bool {
        match &self.transport {
            Transport::Stdio { .. } => self.tools_list_changed,
            Transport::Http(client) => self.tools_list_changed || client.is_tools_list_changed(),
        }
    }

    /// Returns `true` and clears the flag if this downstream emitted `notifications/tools/list_changed`.
    pub fn take_tools_list_changed(&mut self) -> bool {
        let local = std::mem::take(&mut self.tools_list_changed);
        match &mut self.transport {
            Transport::Stdio { .. } => local,
            Transport::Http(client) => local || client.take_tools_list_changed(),
        }
    }

    /// Re-fetches `tools/list` from the downstream server (used after `notifications/tools/list_changed`).
    pub async fn refresh_tools(&mut self) -> Result<Vec<ToolDefinition>, MuxError> {
        let tools = match &mut self.transport {
            Transport::Stdio { .. } => {
                let tools_result = self
                    .send_stdio_request("tools/list", Some(json!({})))
                    .await?;
                let parsed: ToolsListResult =
                    serde_json::from_value(tools_result).map_err(|source| MuxError::Json {
                        server: self.server_name.clone(),
                        source,
                    })?;
                parsed.tools
            }
            Transport::Http(client) => client.refresh_tools().await?,
        };
        self.tools = tools.clone();
        self.tools_list_changed = false;
        Ok(tools)
    }

    pub async fn call_tool(
        &mut self,
        tool_name: &str,
        arguments: Value,
    ) -> Result<ToolCallResult, MuxError> {
        match &mut self.transport {
            Transport::Stdio { .. } => {
                let params = json!({
                    "name": tool_name,
                    "arguments": arguments
                });
                let result = self.send_stdio_request("tools/call", Some(params)).await?;
                serde_json::from_value(result).map_err(|source| MuxError::Json {
                    server: self.server_name.clone(),
                    source,
                })
            }
            Transport::Http(client) => client.call_tool(tool_name, arguments).await,
        }
    }

    pub async fn read_resource(&mut self, uri: &str) -> Result<ResourceReadResult, MuxError> {
        match &mut self.transport {
            Transport::Stdio { .. } => {
                let params = json!({ "uri": uri });
                let result = self
                    .send_stdio_request("resources/read", Some(params))
                    .await?;
                serde_json::from_value(result).map_err(|source| MuxError::Json {
                    server: self.server_name.clone(),
                    source,
                })
            }
            Transport::Http(client) => client.read_resource(uri).await,
        }
    }

    pub async fn get_prompt(
        &mut self,
        name: &str,
        arguments: Value,
    ) -> Result<PromptGetResult, MuxError> {
        match &mut self.transport {
            Transport::Stdio { .. } => {
                let params = json!({
                    "name": name,
                    "arguments": arguments
                });
                let result = self.send_stdio_request("prompts/get", Some(params)).await?;
                serde_json::from_value(result).map_err(|source| MuxError::Json {
                    server: self.server_name.clone(),
                    source,
                })
            }
            Transport::Http(client) => client.get_prompt(name, arguments).await,
        }
    }

    pub async fn shutdown(&mut self) {
        match &mut self.transport {
            Transport::Stdio { child, stdin, .. } => {
                // Close stdin first so well-behaved stdio MCP servers exit cleanly on EOF.
                drop(stdin.take());

                match tokio::time::timeout(Duration::from_millis(500), child.wait()).await {
                    Ok(Ok(status)) => {
                        debug!(server = %self.server_name, %status, "downstream MCP server exited");
                    }
                    Ok(Err(err)) => {
                        warn!(server = %self.server_name, error = %err, "error waiting for downstream server");
                        let _ = child.kill().await;
                    }
                    Err(_) => {
                        debug!(server = %self.server_name, "downstream server timed out on shutdown; killing");
                        let _ = child.kill().await;
                    }
                }
            }
            Transport::Http(client) => {
                client.shutdown().await;
            }
        }
    }

    async fn send_stdio_notification(
        &mut self,
        method: &str,
        params: Option<Value>,
    ) -> Result<(), MuxError> {
        let req = JsonRpcRequest {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id: None,
            method: method.to_string(),
            params,
        };
        self.write_stdio_message(&req).await
    }

    async fn send_stdio_request(
        &mut self,
        method: &str,
        params: Option<Value>,
    ) -> Result<Value, MuxError> {
        let id = match &mut self.transport {
            Transport::Stdio { next_id, .. } => {
                let id = *next_id;
                *next_id += 1;
                id
            }
            Transport::Http(_) => {
                return Err(MuxError::Protocol {
                    server: self.server_name.clone(),
                    message: "stdio request attempted on HTTP transport".to_string(),
                });
            }
        };
        let expected_id = Value::from(id);

        let req = JsonRpcRequest {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id: Some(expected_id.clone()),
            method: method.to_string(),
            params,
        };
        self.write_stdio_message(&req).await?;
        let resp = tokio::time::timeout(
            DEFAULT_DOWNSTREAM_TIMEOUT,
            self.read_stdio_response(&expected_id),
        )
        .await
        .map_err(|_| MuxError::Timeout {
            server: self.server_name.clone(),
            method: method.to_string(),
        })??;

        if let Some(err) = resp.error {
            return Err(MuxError::JsonRpc {
                server: self.server_name.clone(),
                code: err.code,
                message: err.message,
                data: err.data,
            });
        }

        resp.result.ok_or_else(|| MuxError::Protocol {
            server: self.server_name.clone(),
            message: format!("response for '{method}' missing both result and error"),
        })
    }

    async fn write_stdio_message(&mut self, req: &JsonRpcRequest) -> Result<(), MuxError> {
        let mut line = serde_json::to_string(req).map_err(|source| MuxError::Json {
            server: self.server_name.clone(),
            source,
        })?;
        line.push('\n');

        let server_name = self.server_name.clone();
        let stdin = match &mut self.transport {
            Transport::Stdio { stdin, .. } => stdin.as_mut().ok_or_else(|| MuxError::Closed {
                server: server_name.clone(),
            })?,
            Transport::Http(_) => {
                return Err(MuxError::Protocol {
                    server: server_name,
                    message: "stdio write attempted on HTTP transport".to_string(),
                });
            }
        };

        stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|source| MuxError::Io {
                server: server_name.clone(),
                source,
            })?;
        stdin.flush().await.map_err(|source| MuxError::Io {
            server: server_name,
            source,
        })?;
        Ok(())
    }

    async fn read_stdio_response(
        &mut self,
        expected_id: &Value,
    ) -> Result<JsonRpcResponse, MuxError> {
        let server_name = self.server_name.clone();
        let tools_list_changed = &mut self.tools_list_changed;
        let (child, stdout) = match &mut self.transport {
            Transport::Stdio { child, stdout, .. } => (child, stdout),
            Transport::Http(_) => {
                return Err(MuxError::Protocol {
                    server: server_name,
                    message: "stdio read attempted on HTTP transport".to_string(),
                });
            }
        };

        let mut raw_buf = Vec::new();
        let response = loop {
            raw_buf.clear();
            let hit_eof = read_bounded_line_bytes(
                stdout,
                &mut raw_buf,
                MAX_DOWNSTREAM_LINE_BYTES,
                &server_name,
            )
            .await?;

            if hit_eof {
                let detail = match child.try_wait() {
                    Ok(Some(status)) => format!("process exited with {status}"),
                    Ok(None) => "stdout EOF while process still running".to_string(),
                    Err(err) => format!("process status unavailable: {err}"),
                };
                return Err(MuxError::UnexpectedEof {
                    server: server_name,
                    detail,
                });
            }

            let line = String::from_utf8_lossy(&raw_buf);
            let trimmed = line.trim_end_matches(&['\r', '\n'][..]).trim();
            if trimmed.is_empty() {
                continue;
            }

            let raw: Value = serde_json::from_str(trimmed).map_err(|source| MuxError::Json {
                server: server_name.clone(),
                source,
            })?;

            // Track server-initiated notifications immediately so error/EOF paths cannot drop them.
            if raw.get("id").is_none_or(Value::is_null) && raw.get("method").is_some() {
                let notif_method = raw.get("method").and_then(Value::as_str).unwrap_or("");
                if notif_method == "notifications/tools/list_changed" {
                    *tools_list_changed = true;
                }
                debug!(
                    server = %server_name,
                    method = %notif_method,
                    "observed downstream notification"
                );
                continue;
            }

            let resp: JsonRpcResponse =
                serde_json::from_value(raw).map_err(|source| MuxError::Json {
                    server: server_name.clone(),
                    source,
                })?;

            if &resp.id != expected_id {
                return Err(MuxError::Protocol {
                    server: server_name,
                    message: format!(
                        "mismatched JSON-RPC response id: expected {expected_id}, got {}",
                        resp.id
                    ),
                });
            }

            break resp;
        };

        Ok(response)
    }
}

pub(crate) async fn read_bounded_line_bytes<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
    server_name: &str,
) -> Result<bool, MuxError> {
    out.clear();
    loop {
        let available = reader.fill_buf().await.map_err(|source| MuxError::Io {
            server: server_name.to_string(),
            source,
        })?;
        if available.is_empty() {
            return Ok(out.is_empty());
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let chunk_len = pos + 1;
            if out.len().saturating_add(chunk_len) > max_bytes {
                reader.consume(chunk_len);
                return Err(MuxError::PayloadTooLarge {
                    server: server_name.to_string(),
                    limit: max_bytes,
                });
            }
            out.extend_from_slice(&available[..chunk_len]);
            reader.consume(chunk_len);
            return Ok(false);
        }
        let avail_len = available.len();
        if out.len().saturating_add(avail_len) > max_bytes {
            reader.consume(avail_len);
            // Drain remainder of oversized line so the stream stays synchronized.
            loop {
                let more = reader.fill_buf().await.map_err(|source| MuxError::Io {
                    server: server_name.to_string(),
                    source,
                })?;
                if more.is_empty() {
                    break;
                }
                if let Some(pos) = more.iter().position(|&b| b == b'\n') {
                    reader.consume(pos + 1);
                    break;
                }
                let n = more.len();
                reader.consume(n);
            }
            return Err(MuxError::PayloadTooLarge {
                server: server_name.to_string(),
                limit: max_bytes,
            });
        }
        out.extend_from_slice(available);
        reader.consume(avail_len);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use capring_core::PolicyConfig;
    use futures_util::StreamExt;
    use tokio::sync::Mutex;

    use super::*;
    use crate::http_server;
    use crate::router::MuxRouter;

    async fn make_empty_router() -> Arc<Mutex<MuxRouter>> {
        let router = MuxRouter::start(PolicyConfig::default(), None, None)
            .await
            .expect("empty router should start");
        Arc::new(Mutex::new(router))
    }

    #[tokio::test]
    async fn http_server_and_client_roundtrip_json_and_sse() {
        let router = make_empty_router().await;
        let handle = http_server::start_http_server(0, Arc::clone(&router))
            .await
            .expect("http server should bind");
        assert!(handle.addr.ip().is_loopback());

        // 1. Connect DownstreamClient over HTTP (JSON response path).
        let mut client = DownstreamClient::connect_http("upstream", &handle.url())
            .await
            .expect("http client should initialize");
        assert_eq!(client.server_name(), "upstream");
        assert_eq!(client.tools().len(), 1);
        assert_eq!(client.tools()[0].name, "capring__quarantined_extract");

        // Calling a nonexistent tool should surface JSON-RPC -32602 error.
        let err = client
            .call_tool("missing_tool", json!({}))
            .await
            .expect_err("unknown tool must fail");
        match err {
            MuxError::JsonRpc { code, .. } => assert_eq!(code, -32602),
            other => panic!("expected JsonRpc error, got {other:?}"),
        }
        client.shutdown().await;

        // 2. Connect HttpDownstreamClient via SSE mode (?stream=1).
        let sse_url = format!("{}?stream=1", handle.url());
        let mut sse_client = HttpDownstreamClient::connect("upstream-sse", &sse_url)
            .await
            .expect("sse client should initialize");
        assert_eq!(sse_client.tools().len(), 1);
        assert_eq!(sse_client.tools()[0].name, "capring__quarantined_extract");
        sse_client.shutdown().await;

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn http_server_protocol_edges_parse_error_notification_ping_and_get_sse() {
        let router = make_empty_router().await;
        let handle = http_server::start_http_server(0, Arc::clone(&router))
            .await
            .expect("http server should bind");

        let raw_client = reqwest::Client::new();

        // Invalid JSON -> 200 OK with -32700 JSON-RPC Parse error.
        let bad_resp = raw_client
            .post(handle.url())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body("{not-valid-json")
            .send()
            .await
            .unwrap();
        assert_eq!(bad_resp.status(), reqwest::StatusCode::OK);
        let bad_rpc: JsonRpcResponse = bad_resp.json().await.unwrap();
        assert_eq!(bad_rpc.error.as_ref().map(|e| e.code), Some(-32700));

        // Invalid JSON with Accept: text/event-stream -> SSE framed -32700.
        let bad_sse = raw_client
            .post(handle.url())
            .header(reqwest::header::ACCEPT, "text/event-stream")
            .body("{bad")
            .send()
            .await
            .unwrap();
        assert_eq!(bad_sse.status(), reqwest::StatusCode::OK);
        let ct = bad_sse
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.contains("text/event-stream"));
        let sse_body = bad_sse.text().await.unwrap();
        assert!(sse_body.contains("event: message"));
        assert!(sse_body.contains("-32700"));

        // Notification -> 202 Accepted empty body.
        let notif_resp = raw_client
            .post(handle.url())
            .json(&JsonRpcRequest::notification(
                "notifications/initialized",
                None,
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(notif_resp.status(), reqwest::StatusCode::ACCEPTED);
        assert!(notif_resp.text().await.unwrap().is_empty());

        // Ping & unknown method.
        let ping_resp = raw_client
            .post(handle.url())
            .json(&JsonRpcRequest::new(Some(json!(1)), "ping", None))
            .send()
            .await
            .unwrap();
        let ping_rpc: JsonRpcResponse = ping_resp.json().await.unwrap();
        assert_eq!(ping_rpc.result, Some(json!({})));

        let unknown_resp = raw_client
            .post(handle.url())
            .json(&JsonRpcRequest::new(Some(json!(2)), "nope/method", None))
            .send()
            .await
            .unwrap();
        let unknown_rpc: JsonRpcResponse = unknown_resp.json().await.unwrap();
        assert_eq!(unknown_rpc.error.as_ref().map(|e| e.code), Some(-32601));

        // GET /mcp -> SSE stream emitting initial endpoint event, and server still shuts down cleanly.
        let get_resp = raw_client
            .get(handle.url())
            .header(reqwest::header::ACCEPT, "text/event-stream")
            .send()
            .await
            .unwrap();
        assert_eq!(get_resp.status(), reqwest::StatusCode::OK);
        let mut byte_stream = get_resp.bytes_stream();
        let first_chunk = tokio::time::timeout(Duration::from_secs(2), byte_stream.next())
            .await
            .expect("initial SSE event should arrive promptly")
            .expect("stream should yield a chunk")
            .expect("chunk should be ok");
        let first_text = String::from_utf8_lossy(&first_chunk);
        assert!(first_text.contains("event: endpoint"));
        assert!(first_text.contains("data: /mcp"));

        tokio::time::timeout(Duration::from_secs(3), handle.shutdown())
            .await
            .expect("server should shut down cleanly even with open GET SSE stream");
    }
}

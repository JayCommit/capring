use std::time::Duration;

use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{json, Value};
use tracing::debug;

use crate::downstream::MuxError;
use crate::protocol::{
    JsonRpcRequest, JsonRpcResponse, PromptDefinition, PromptGetResult, ResourceDefinition,
    ResourceReadResult, ResourceTemplateDefinition, ToolCallResult, ToolDefinition,
    JSONRPC_VERSION, MCP_PROTOCOL_VERSION,
};

const MAX_SSE_BUFFER_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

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

/// MCP downstream client communicating over Streamable HTTP / SSE.
pub struct HttpDownstreamClient {
    server_name: String,
    url: String,
    client: reqwest::Client,
    session_id: Option<String>,
    next_id: u64,
    tools: Vec<ToolDefinition>,
    resources: Vec<ResourceDefinition>,
    resource_templates: Vec<ResourceTemplateDefinition>,
    prompts: Vec<PromptDefinition>,
    tools_list_changed: bool,
}

impl HttpDownstreamClient {
    /// Connects to a downstream MCP server over Streamable HTTP, runs the MCP
    /// initialization handshake, and fetches its tool, resource, and prompt definitions.
    pub async fn connect(server_name: &str, url: &str) -> Result<Self, MuxError> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(DEFAULT_HTTP_REQUEST_TIMEOUT)
            .build()
            .map_err(|err| MuxError::Http {
                server: server_name.to_string(),
                message: format!("failed to build HTTP client: {err}"),
            })?;

        let mut this = Self {
            server_name: server_name.to_string(),
            url: url.to_string(),
            client,
            session_id: None,
            next_id: 1,
            tools: Vec::new(),
            resources: Vec::new(),
            resource_templates: Vec::new(),
            prompts: Vec::new(),
            tools_list_changed: false,
        };

        if let Err(err) = this.initialize_handshake().await {
            this.shutdown().await;
            return Err(err);
        }

        Ok(this)
    }

    async fn initialize_handshake(&mut self) -> Result<(), MuxError> {
        let init_params = json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": "capring-mux",
                "version": env!("CARGO_PKG_VERSION")
            }
        });

        let init_result = self.send_request("initialize", Some(init_params)).await?;
        let caps = init_result
            .get("capabilities")
            .cloned()
            .unwrap_or(Value::Null);

        self.send_notification("notifications/initialized", None)
            .await?;

        let tools_result = self.send_request("tools/list", Some(json!({}))).await?;
        let parsed: ToolsListResult =
            serde_json::from_value(tools_result).map_err(|source| MuxError::Json {
                server: self.server_name.clone(),
                source,
            })?;
        self.tools = parsed.tools;

        if caps.get("resources").is_some() {
            if let Ok(res_val) = self.send_request("resources/list", Some(json!({}))).await {
                if let Ok(parsed_res) = serde_json::from_value::<ResourcesListResult>(res_val) {
                    self.resources = parsed_res.resources;
                }
            }
            if let Ok(tpl_val) = self
                .send_request("resources/templates/list", Some(json!({})))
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
            if let Ok(pr_val) = self.send_request("prompts/list", Some(json!({}))).await {
                if let Ok(parsed_pr) = serde_json::from_value::<PromptsListResult>(pr_val) {
                    self.prompts = parsed_pr.prompts;
                }
            }
        }

        debug!(
            server = %self.server_name,
            url = %self.url,
            tool_count = self.tools.len(),
            resource_count = self.resources.len(),
            prompt_count = self.prompts.len(),
            "downstream HTTP MCP server initialized"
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

    pub fn is_tools_list_changed(&self) -> bool {
        self.tools_list_changed
    }

    pub fn clear_tools_list_changed(&mut self) {
        self.tools_list_changed = false;
    }

    pub fn take_tools_list_changed(&mut self) -> bool {
        std::mem::take(&mut self.tools_list_changed)
    }

    pub async fn refresh_tools(&mut self) -> Result<Vec<ToolDefinition>, MuxError> {
        let tools_result = self.send_request("tools/list", Some(json!({}))).await?;
        let parsed: ToolsListResult =
            serde_json::from_value(tools_result).map_err(|source| MuxError::Json {
                server: self.server_name.clone(),
                source,
            })?;
        self.tools = parsed.tools.clone();
        self.tools_list_changed = false;
        Ok(parsed.tools)
    }

    pub async fn call_tool(
        &mut self,
        tool_name: &str,
        arguments: Value,
    ) -> Result<ToolCallResult, MuxError> {
        let params = json!({
            "name": tool_name,
            "arguments": arguments
        });
        let result = self.send_request("tools/call", Some(params)).await?;
        serde_json::from_value(result).map_err(|source| MuxError::Json {
            server: self.server_name.clone(),
            source,
        })
    }

    pub async fn read_resource(&mut self, uri: &str) -> Result<ResourceReadResult, MuxError> {
        let params = json!({ "uri": uri });
        let result = self.send_request("resources/read", Some(params)).await?;
        serde_json::from_value(result).map_err(|source| MuxError::Json {
            server: self.server_name.clone(),
            source,
        })
    }

    pub async fn get_prompt(
        &mut self,
        name: &str,
        arguments: Value,
    ) -> Result<PromptGetResult, MuxError> {
        let params = json!({
            "name": name,
            "arguments": arguments
        });
        let result = self.send_request("prompts/get", Some(params)).await?;
        serde_json::from_value(result).map_err(|source| MuxError::Json {
            server: self.server_name.clone(),
            source,
        })
    }

    pub async fn shutdown(&mut self) {
        if let Some(session_id) = self.session_id.take() {
            let _ = self
                .client
                .delete(&self.url)
                .header("Mcp-Session-Id", session_id)
                .timeout(Duration::from_secs(2))
                .send()
                .await;
        }
    }

    async fn send_notification(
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

        let resp = self.post_json(&req).await?;
        self.capture_session_id(&resp);

        let status = resp.status();
        if !matches!(status.as_u16(), 200 | 202 | 204) {
            let body = resp.text().await.unwrap_or_default();
            return Err(MuxError::Http {
                server: self.server_name.clone(),
                message: format!("notification '{method}' failed with HTTP {status}: {body}"),
            });
        }

        Ok(())
    }

    async fn send_request(
        &mut self,
        method: &str,
        params: Option<Value>,
    ) -> Result<Value, MuxError> {
        let id = self.next_id;
        self.next_id += 1;
        let expected_id = Value::from(id);

        let req = JsonRpcRequest {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id: Some(expected_id.clone()),
            method: method.to_string(),
            params,
        };

        let resp = self.post_json(&req).await?;
        self.capture_session_id(&resp);

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(MuxError::Http {
                server: self.server_name.clone(),
                message: format!("request '{method}' failed with HTTP {status}: {body}"),
            });
        }

        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|val| val.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();

        let rpc_resp = if content_type.contains("text/event-stream") {
            self.read_sse_response(resp, &expected_id).await?
        } else {
            let body = resp.text().await.map_err(|err| MuxError::Http {
                server: self.server_name.clone(),
                message: format!("failed to read HTTP response body: {err}"),
            })?;

            if !content_type.contains("application/json") && looks_like_sse(&body) {
                self.parse_sse_text_response(&body, &expected_id)?
            } else {
                self.parse_json_response(&body, &expected_id)?
            }
        };

        if let Some(err) = rpc_resp.error {
            return Err(MuxError::JsonRpc {
                server: self.server_name.clone(),
                code: err.code,
                message: err.message,
                data: err.data,
            });
        }

        rpc_resp.result.ok_or_else(|| MuxError::Protocol {
            server: self.server_name.clone(),
            message: format!("response for '{method}' missing both result and error"),
        })
    }

    async fn post_json(&self, req: &JsonRpcRequest) -> Result<reqwest::Response, MuxError> {
        let mut builder = self
            .client
            .post(&self.url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(
                reqwest::header::ACCEPT,
                "application/json, text/event-stream",
            )
            .json(req);

        if let Some(session_id) = &self.session_id {
            builder = builder.header("Mcp-Session-Id", session_id);
        }

        builder.send().await.map_err(|err| MuxError::Http {
            server: self.server_name.clone(),
            message: format!("HTTP POST to '{}' failed: {err}", self.url),
        })
    }

    fn capture_session_id(&mut self, resp: &reqwest::Response) {
        if let Some(session_id) = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|val| val.to_str().ok())
            .map(str::trim)
            .filter(|val| !val.is_empty())
        {
            self.session_id = Some(session_id.to_string());
        }
    }

    fn parse_json_response(
        &self,
        body: &str,
        expected_id: &Value,
    ) -> Result<JsonRpcResponse, MuxError> {
        let resp: JsonRpcResponse =
            serde_json::from_str(body.trim()).map_err(|source| MuxError::Json {
                server: self.server_name.clone(),
                source,
            })?;

        if &resp.id != expected_id {
            return Err(MuxError::Protocol {
                server: self.server_name.clone(),
                message: format!(
                    "mismatched JSON-RPC response id: expected {expected_id}, got {}",
                    resp.id
                ),
            });
        }

        Ok(resp)
    }

    async fn read_sse_response(
        &mut self,
        resp: reqwest::Response,
        expected_id: &Value,
    ) -> Result<JsonRpcResponse, MuxError> {
        let mut parser = SseEventParser::default();
        let mut stream = resp.bytes_stream();

        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(|err| MuxError::Http {
                server: self.server_name.clone(),
                message: format!("failed reading SSE chunk: {err}"),
            })?;

            let events = parser.push_chunk(&chunk, &self.server_name)?;
            for event in events {
                if let Some(rpc_resp) = self.handle_sse_event(event, expected_id)? {
                    return Ok(rpc_resp);
                }
            }
        }

        for event in parser.finish() {
            if let Some(rpc_resp) = self.handle_sse_event(event, expected_id)? {
                return Ok(rpc_resp);
            }
        }

        Err(MuxError::Protocol {
            server: self.server_name.clone(),
            message: format!("SSE stream ended without JSON-RPC response for id {expected_id}"),
        })
    }

    fn parse_sse_text_response(
        &mut self,
        body: &str,
        expected_id: &Value,
    ) -> Result<JsonRpcResponse, MuxError> {
        let mut parser = SseEventParser::default();
        let mut events = parser.push_chunk(body.as_bytes(), &self.server_name)?;
        events.extend(parser.finish());

        for event in events {
            if let Some(rpc_resp) = self.handle_sse_event(event, expected_id)? {
                return Ok(rpc_resp);
            }
        }

        Err(MuxError::Protocol {
            server: self.server_name.clone(),
            message: format!("SSE body contained no JSON-RPC response for id {expected_id}"),
        })
    }

    fn handle_sse_event(
        &mut self,
        event: SseEvent,
        expected_id: &Value,
    ) -> Result<Option<JsonRpcResponse>, MuxError> {
        let event_name = event.event_type.as_deref().unwrap_or("message");
        if event_name != "message" {
            debug!(
                server = %self.server_name,
                event = %event_name,
                "ignoring non-message SSE event"
            );
            return Ok(None);
        }

        let trimmed = event.data.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }

        let raw: Value = serde_json::from_str(trimmed).map_err(|source| MuxError::Json {
            server: self.server_name.clone(),
            source,
        })?;

        if raw.get("id").is_none_or(Value::is_null) && raw.get("method").is_some() {
            let notif_method = raw.get("method").and_then(Value::as_str).unwrap_or("");
            if notif_method == "notifications/tools/list_changed" {
                self.tools_list_changed = true;
            }
            debug!(
                server = %self.server_name,
                method = %notif_method,
                "observed downstream SSE notification"
            );
            return Ok(None);
        }

        let resp: JsonRpcResponse =
            serde_json::from_value(raw).map_err(|source| MuxError::Json {
                server: self.server_name.clone(),
                source,
            })?;

        if &resp.id != expected_id {
            return Err(MuxError::Protocol {
                server: self.server_name.clone(),
                message: format!(
                    "mismatched JSON-RPC response id: expected {expected_id}, got {}",
                    resp.id
                ),
            });
        }

        Ok(Some(resp))
    }
}

fn looks_like_sse(body: &str) -> bool {
    body.lines()
        .map(|l| l.trim_end_matches('\r'))
        .any(|l| l.starts_with("data:") || l.starts_with("event:"))
}

#[derive(Debug, PartialEq, Eq)]
struct SseEvent {
    event_type: Option<String>,
    data: String,
}

#[derive(Default)]
struct SseEventParser {
    buffer: Vec<u8>,
    event_type: Option<String>,
    data_lines: Vec<String>,
}

impl SseEventParser {
    fn push_chunk(&mut self, chunk: &[u8], server_name: &str) -> Result<Vec<SseEvent>, MuxError> {
        if self.buffer.len().saturating_add(chunk.len()) > MAX_SSE_BUFFER_BYTES {
            return Err(MuxError::PayloadTooLarge {
                server: server_name.to_string(),
                limit: MAX_SSE_BUFFER_BYTES,
            });
        }
        self.buffer.extend_from_slice(chunk);
        let mut events = Vec::new();
        let mut start = 0;

        while let Some(rel_pos) = self.buffer[start..].iter().position(|&b| b == b'\n') {
            let end = start + rel_pos;
            let mut line_bytes = &self.buffer[start..end];
            if line_bytes.ends_with(b"\r") {
                line_bytes = &line_bytes[..line_bytes.len() - 1];
            }
            let line = String::from_utf8_lossy(line_bytes).into_owned();
            if let Some(ev) = self.process_line(&line) {
                events.push(ev);
            }
            start = end + 1;
        }

        if start > 0 {
            self.buffer.drain(..start);
        }

        Ok(events)
    }

    fn finish(&mut self) -> Vec<SseEvent> {
        let mut events = Vec::new();
        if !self.buffer.is_empty() {
            let mut line_bytes = self.buffer.as_slice();
            if line_bytes.ends_with(b"\r") {
                line_bytes = &line_bytes[..line_bytes.len() - 1];
            }
            let line = String::from_utf8_lossy(line_bytes).into_owned();
            self.buffer.clear();
            if let Some(ev) = self.process_line(&line) {
                events.push(ev);
            }
        }
        if let Some(ev) = self.flush_event() {
            events.push(ev);
        }
        events
    }

    fn process_line(&mut self, line: &str) -> Option<SseEvent> {
        if line.is_empty() {
            return self.flush_event();
        }
        if line.starts_with(':') {
            return None;
        }

        let (field, value) = match line.split_once(':') {
            Some((f, rest)) => (f, rest.strip_prefix(' ').unwrap_or(rest)),
            None => (line, ""),
        };

        match field {
            "event" => {
                self.event_type = Some(value.to_string());
            }
            "data" => {
                self.data_lines.push(value.to_string());
            }
            _ => {}
        }

        None
    }

    fn flush_event(&mut self) -> Option<SseEvent> {
        let event_type = self.event_type.take();
        if self.data_lines.is_empty() {
            return None;
        }
        let data = self.data_lines.join("\n");
        self.data_lines.clear();
        Some(SseEvent { event_type, data })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_parser_handles_crlf_multiline_comments_and_chunk_splits() {
        let mut parser = SseEventParser::default();
        let payload = concat!(
            ": keepalive\r\n",
            "event: endpoint\r\n",
            "data: /mcp\r\n\r\n",
            "event: message\r\n",
            "data: {\"jsonrpc\":\"2.0\",\r\n",
            "data: \"id\":1,\"result\":{\"ok\":true}}\r\n\r\n"
        );

        let mut events = Vec::new();
        for chunk in payload.as_bytes().chunks(7) {
            events.extend(parser.push_chunk(chunk, "test").unwrap());
        }
        events.extend(parser.finish());

        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event_type.as_deref(), Some("endpoint"));
        assert_eq!(events[0].data, "/mcp");
        assert_eq!(events[1].event_type.as_deref(), Some("message"));
        let parsed: JsonRpcResponse = serde_json::from_str(&events[1].data).unwrap();
        assert_eq!(parsed.id, json!(1));
        assert_eq!(parsed.result, Some(json!({"ok": true})));
    }
}

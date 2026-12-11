//! CapRing Mux: Async Tokio MCP JSON-RPC 2.0 Multiplexer (stdio & Streamable HTTP/SSE).

pub mod downstream;
pub mod http_client;
pub mod http_server;
pub mod protocol;
mod quarantine_exec;
pub mod router;
pub mod server;

pub use downstream::{DownstreamClient, MuxError};
pub use http_client::HttpDownstreamClient;
pub use http_server::{start_http_server, HttpServerHandle};
pub use protocol::{
    negotiate_protocol_version, ContentBlock, JsonRpcError, JsonRpcRequest, JsonRpcResponse,
    PromptArgument, PromptDefinition, PromptGetResult, PromptMessage, ResourceContent,
    ResourceDefinition, ResourceReadResult, ResourceTemplateDefinition, RootDefinition,
    ToolCallResult, ToolDefinition, JSONRPC_VERSION, MCP_LATEST_PROTOCOL_VERSION,
    MCP_PROTOCOL_VERSION, SUPPORTED_PROTOCOL_VERSIONS,
};
pub use router::{MuxCallOutcome, MuxRouter, MuxRouterError, QUARANTINED_EXTRACT_TOOL};
pub use server::{serve_io, serve_stdio};

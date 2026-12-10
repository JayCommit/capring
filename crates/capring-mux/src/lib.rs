//! CapRing Mux: Async Tokio MCP JSON-RPC 2.0 Multiplexer (stdio & Streamable HTTP/SSE).

pub mod downstream;
pub mod http_client;
pub mod http_server;
pub mod protocol;
pub mod router;
pub mod server;

pub use downstream::{DownstreamClient, MuxError};
pub use http_client::HttpDownstreamClient;
pub use http_server::{start_http_server, HttpServerHandle};
pub use protocol::{
    ContentBlock, JsonRpcError, JsonRpcRequest, JsonRpcResponse, ToolCallResult, ToolDefinition,
    JSONRPC_VERSION, MCP_PROTOCOL_VERSION,
};
pub use router::{MuxCallOutcome, MuxRouter, MuxRouterError};
pub use server::{serve_io, serve_stdio};

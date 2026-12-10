use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use futures_util::stream::{self, Stream};
use serde::Deserialize;
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch, Mutex};
use tracing::{debug, warn};

use crate::downstream::MuxError;
use crate::protocol::{JsonRpcRequest, JsonRpcResponse, JSONRPC_VERSION};
use crate::router::MuxRouter;

const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone)]
struct AppState {
    router: Arc<Mutex<MuxRouter>>,
    session_counter: Arc<AtomicU64>,
    sse_stop_rx: watch::Receiver<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct StreamQuery {
    stream: Option<String>,
}

/// Handle to a running upstream Streamable HTTP / SSE MCP server.
pub struct HttpServerHandle {
    pub addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: tokio::task::JoinHandle<()>,
}

impl HttpServerHandle {
    /// Returns the MCP endpoint URL (`http://127.0.0.1:<port>/mcp`).
    pub fn url(&self) -> String {
        format!("http://{}/mcp", self.addr)
    }

    /// Gracefully shuts down the HTTP server and awaits task completion.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Err(err) = self.join_handle.await {
            warn!(error = %err, "upstream HTTP MCP server task failed");
        }
    }
}

/// Starts an upstream Streamable HTTP / SSE MCP server bound strictly to `127.0.0.1:<port>`.
pub async fn start_http_server(
    port: u16,
    router: Arc<Mutex<MuxRouter>>,
) -> Result<HttpServerHandle, MuxError> {
    let bind_addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|source| MuxError::Io {
            server: "upstream-http".to_string(),
            source,
        })?;
    let addr = listener.local_addr().map_err(|source| MuxError::Io {
        server: "upstream-http".to_string(),
        source,
    })?;

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let (sse_stop_tx, sse_stop_rx) = watch::channel(false);

    let state = AppState {
        router,
        session_counter: Arc::new(AtomicU64::new(1)),
        sse_stop_rx,
    };

    let app = Router::new()
        .route(
            "/mcp",
            post(handle_post).get(handle_get).delete(handle_delete),
        )
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .with_state(state);

    let join_handle = tokio::spawn(async move {
        let server = axum::serve(listener, app).with_graceful_shutdown(async move {
            let _ = shutdown_rx.await;
            let _ = sse_stop_tx.send(true);
        });
        if let Err(err) = server.await {
            warn!(error = %err, "upstream HTTP MCP server exited with error");
        }
    });

    debug!(%addr, "upstream Streamable HTTP MCP server listening");

    Ok(HttpServerHandle {
        addr,
        shutdown_tx: Some(shutdown_tx),
        join_handle,
    })
}

async fn handle_post(
    State(state): State<AppState>,
    Query(query): Query<StreamQuery>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if !capring_ui::is_allowed_localhost_origin(&headers) {
        return (StatusCode::FORBIDDEN, "cross-origin MCP request denied").into_response();
    }

    let sse_mode = wants_sse(&headers, &query);

    let req: JsonRpcRequest = match serde_json::from_str(body.trim()) {
        Ok(req) => req,
        Err(err) => {
            let resp =
                JsonRpcResponse::err(Value::Null, -32700, format!("Parse error: {err}"), None);
            return format_rpc_response(&resp, sse_mode, None);
        }
    };

    if req.jsonrpc != JSONRPC_VERSION {
        let Some(id) = req.id else {
            return (StatusCode::BAD_REQUEST, "unsupported jsonrpc version").into_response();
        };
        let resp = JsonRpcResponse::err(
            id,
            -32600,
            format!(
                "Invalid Request: unsupported jsonrpc version '{}'",
                req.jsonrpc
            ),
            None,
        );
        return format_rpc_response(&resp, sse_mode, None);
    }

    let Some(id) = req.id.clone() else {
        return (StatusCode::ACCEPTED, "").into_response();
    };

    let session_id = if req.method == "initialize" {
        let num = state.session_counter.fetch_add(1, Ordering::Relaxed);
        Some(format!("capring-session-{num}"))
    } else {
        None
    };

    let resp = {
        let mut guard = state.router.lock().await;
        guard
            .dispatch_rpc_request(id, &req.method, req.params)
            .await
    };
    format_rpc_response(&resp, sse_mode, session_id)
}

async fn handle_get(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !capring_ui::is_allowed_localhost_origin(&headers) {
        return (StatusCode::FORBIDDEN, "cross-origin MCP SSE denied").into_response();
    }
    sse_endpoint_stream(state.sse_stop_rx.clone()).into_response()
}

fn sse_endpoint_stream(
    sse_stop_rx: watch::Receiver<bool>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let stream = stream::unfold((false, sse_stop_rx), |(sent_initial, mut rx)| async move {
        if !sent_initial {
            return Some((
                Ok(Event::default().event("endpoint").data("/mcp")),
                (true, rx),
            ));
        }

        loop {
            if *rx.borrow_and_update() {
                return None;
            }
            if rx.changed().await.is_err() {
                return None;
            }
        }
    });

    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keepalive"),
    )
}

async fn handle_delete(headers: HeaderMap) -> StatusCode {
    if !capring_ui::is_allowed_localhost_origin(&headers) {
        return StatusCode::FORBIDDEN;
    }
    StatusCode::NO_CONTENT
}

fn wants_sse(headers: &HeaderMap, query: &StreamQuery) -> bool {
    if matches!(
        query.stream.as_deref(),
        Some("1") | Some("true") | Some("yes")
    ) {
        return true;
    }

    let accept = headers
        .get(header::ACCEPT)
        .and_then(|val| val.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    accept.contains("text/event-stream") && !accept.contains("application/json")
}

fn format_rpc_response(
    resp: &JsonRpcResponse,
    sse_mode: bool,
    session_id: Option<String>,
) -> Response {
    let json_body = serde_json::to_string(resp).unwrap_or_else(|err| {
        format!(
            r#"{{"jsonrpc":"2.0","id":null,"error":{{"code":-32603,"message":"Failed to serialize response: {err}"}}}}"#
        )
    });

    let mut response = if sse_mode {
        (
            [
                (header::CONTENT_TYPE, "text/event-stream"),
                (header::CACHE_CONTROL, "no-cache"),
            ],
            format!("event: message\ndata: {json_body}\n\n"),
        )
            .into_response()
    } else {
        ([(header::CONTENT_TYPE, "application/json")], json_body).into_response()
    };

    if let Some(sid) = session_id {
        if let Ok(val) = HeaderValue::from_str(&sid) {
            response.headers_mut().insert("Mcp-Session-Id", val);
        }
    }

    response
}

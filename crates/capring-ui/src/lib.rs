//! Embedded localhost Axum + WebSocket UI server for CapRing's live causal taint graph,
//! workspace snapshot rewind controls, and interactive step-up authorization.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use capring_core::{
    AuditEvent, AuditEventType, AuditLedger, Confidentiality, Integrity, PolicyEvaluator, TaskLease,
};
use capring_snapshot::{RewindReport, SnapshotDiff, SnapshotError, SnapshotStore, SnapshotSummary};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use tokio::sync::{broadcast, oneshot};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

const INDEX_HTML: &str = include_str!("../assets/index.html");
const BROADCAST_CAPACITY: usize = 64;
const MAX_GRAPH_ACTION_NODES: usize = 60;
const MAX_RECENT_EVENTS: usize = 100;

/// Errors returned by [`UiHub`] and [`start_server`].
#[derive(Debug, Error)]
pub enum UiError {
    #[error("step-up request '{0}' was not found")]
    StepUpNotFound(String),
    #[error("snapshot store is not configured")]
    SnapshotStoreUnavailable,
    #[error("snapshot operation failed: {0}")]
    Snapshot(#[from] SnapshotError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Node in the causal taint DAG rendered by the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    pub label: String,
    /// `"session" | "tool" | "source" | "blocked"`
    pub kind: String,
    pub confidentiality: Confidentiality,
    pub integrity: Integrity,
    /// `"trusted" | "internal" | "secret" | "untrusted" | "blocked"`
    pub status: String,
}

/// Directed edge in the causal taint DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    pub label: String,
    pub blocked: bool,
}

/// Pending interactive step-up approval request awaiting user decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingStepUp {
    pub id: String,
    pub tool: String,
    pub reason: String,
    pub redacted_args: Value,
    pub created_at: String,
}

/// Summary of a pre-mutation workspace snapshot checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiSnapshotItem {
    pub id: String,
    pub turn_id: u64,
    pub tool_name: String,
    pub timestamp: String,
    pub file_count: usize,
}

impl From<SnapshotSummary> for UiSnapshotItem {
    fn from(summary: SnapshotSummary) -> Self {
        Self {
            id: summary.id,
            turn_id: summary.turn_id,
            tool_name: summary.tool_name,
            timestamp: summary.timestamp,
            file_count: summary.file_count,
        }
    }
}

/// Sanitized audit event entry streamed to the UI feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiAuditItem {
    pub seq: u64,
    pub timestamp: String,
    pub event_type: String,
    pub tool: String,
    pub decision: Option<String>,
    pub reason: Option<String>,
    pub confidentiality: Confidentiality,
    pub integrity: Integrity,
    pub hash_prefix: String,
}

/// Complete serializable snapshot of UI state pushed over `/api/state` and `/ws`.
///
/// Never contains raw secret values from `CapVault`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiStateSnapshot {
    pub confidentiality: Confidentiality,
    pub integrity: Integrity,
    pub active_lease: Option<TaskLease>,
    pub vaulted_handle_count: usize,
    pub audit_chain_valid: bool,
    pub audit_event_count: usize,
    pub blocked_count: usize,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub snapshots: Vec<UiSnapshotItem>,
    pub pending_approvals: Vec<PendingStepUp>,
    pub recent_events: Vec<UiAuditItem>,
    pub last_rewind: Option<String>,
}

impl Default for UiStateSnapshot {
    fn default() -> Self {
        Self {
            confidentiality: Confidentiality::Public,
            integrity: Integrity::Trusted,
            active_lease: None,
            vaulted_handle_count: 0,
            audit_chain_valid: true,
            audit_event_count: 0,
            blocked_count: 0,
            nodes: vec![GraphNode {
                id: "session".to_string(),
                label: "LLM Session".to_string(),
                kind: "session".to_string(),
                confidentiality: Confidentiality::Public,
                integrity: Integrity::Trusted,
                status: "trusted".to_string(),
            }],
            edges: Vec::new(),
            snapshots: Vec::new(),
            pending_approvals: Vec::new(),
            recent_events: Vec::new(),
            last_rewind: None,
        }
    }
}

/// Thread-safe state coordinator broadcasting taint updates and mediating step-up/rewind actions.
pub struct UiHub {
    state: RwLock<UiStateSnapshot>,
    snapshot_store: RwLock<Option<Arc<SnapshotStore>>>,
    pending_senders: Mutex<HashMap<String, oneshot::Sender<bool>>>,
    tx: broadcast::Sender<String>,
    next_step_up_id: AtomicU64,
}

impl UiHub {
    /// Creates a new [`UiHub`] optionally backed by a [`SnapshotStore`] for one-click rewind.
    #[must_use]
    pub fn new(snapshot_store: Option<Arc<SnapshotStore>>) -> Self {
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        let mut initial = UiStateSnapshot::default();
        if let Some(store) = &snapshot_store {
            if let Ok(list) = store.list_snapshots() {
                initial.snapshots = list.into_iter().map(UiSnapshotItem::from).collect();
            }
        }
        Self {
            state: RwLock::new(initial),
            snapshot_store: RwLock::new(snapshot_store),
            pending_senders: Mutex::new(HashMap::new()),
            tx,
            next_step_up_id: AtomicU64::new(1),
        }
    }

    /// Attaches or replaces the [`SnapshotStore`] after construction.
    pub fn set_snapshot_store(&self, store: Arc<SnapshotStore>) {
        let snapshots = store
            .list_snapshots()
            .map(|list| list.into_iter().map(UiSnapshotItem::from).collect())
            .unwrap_or_default();
        {
            let mut guard = self
                .snapshot_store
                .write()
                .unwrap_or_else(|e| e.into_inner());
            *guard = Some(store);
        }
        {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            state.snapshots = snapshots;
        }
        self.broadcast_current_state();
    }

    /// Synchronizes the UI state snapshot from a [`PolicyEvaluator`] and current snapshot list,
    /// then broadcasts the serialized snapshot to all WebSocket clients.
    pub fn sync_from_evaluator(&self, evaluator: &PolicyEvaluator, snapshots: Vec<UiSnapshotItem>) {
        let events = evaluator.audit.events();
        let audit_chain_valid = AuditLedger::verify_chain(events).is_ok();
        let blocked_count = events
            .iter()
            .filter(|ev| {
                matches!(
                    ev.event_type,
                    AuditEventType::ToolBlocked
                        | AuditEventType::ResourceReadBlocked
                        | AuditEventType::PromptBlocked
                )
            })
            .count();

        let (nodes, edges) = build_causal_graph(evaluator, events);
        let recent_events = events
            .iter()
            .rev()
            .take(MAX_RECENT_EVENTS)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .map(|ev| audit_event_to_ui(ev, evaluator))
            .collect();

        {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            state.confidentiality = evaluator.taint.context_confidentiality;
            state.integrity = evaluator.taint.context_integrity;
            state.active_lease = evaluator.taint.active_lease.clone();
            state.vaulted_handle_count = evaluator.vault.handle_count();
            state.audit_chain_valid = audit_chain_valid;
            state.audit_event_count = events.len();
            state.blocked_count = blocked_count;
            state.nodes = nodes;
            state.edges = edges;
            state.snapshots = snapshots;
            state.recent_events = recent_events;
        }

        self.broadcast_current_state();
    }

    /// Registers a pending step-up approval prompt and returns `(request_id, receiver)`.
    ///
    /// Callers must pass already-redacted arguments; raw secrets must never be supplied.
    pub fn request_step_up(
        &self,
        tool: String,
        reason: String,
        redacted_args: Value,
    ) -> (String, oneshot::Receiver<bool>) {
        let seq = self.next_step_up_id.fetch_add(1, Ordering::Relaxed);
        let id = format!("stepup-{seq}");
        let (sender, receiver) = oneshot::channel();
        let entry = PendingStepUp {
            id: id.clone(),
            tool,
            reason,
            redacted_args,
            created_at: chrono::Utc::now().to_rfc3339(),
        };

        {
            let mut senders = self
                .pending_senders
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            senders.insert(id.clone(), sender);
        }
        {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            state.pending_approvals.push(entry);
        }

        self.broadcast_current_state();
        (id, receiver)
    }

    /// Resolves a pending step-up approval (`approved = true` or `false`) and notifies callers.
    pub fn resolve_step_up(&self, id: &str, approved: bool) -> Result<(), UiError> {
        let sender = {
            let mut senders = self
                .pending_senders
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            senders.remove(id)
        };

        let Some(tx) = sender else {
            return Err(UiError::StepUpNotFound(id.to_string()));
        };

        {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            state.pending_approvals.retain(|item| item.id != id);
        }

        if tx.send(approved).is_err() {
            debug!("step-up receiver for '{id}' was dropped before resolution");
        }
        self.broadcast_current_state();
        Ok(())
    }

    /// Cancels/expires a pending step-up request (e.g. on timeout), removing it from
    /// both active waiters and the UI state and broadcasting the update.
    pub fn cancel_step_up(&self, id: &str) -> bool {
        let removed_sender = {
            let mut senders = self
                .pending_senders
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            senders.remove(id).is_some()
        };
        let removed_ui = {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            let before = state.pending_approvals.len();
            state.pending_approvals.retain(|item| item.id != id);
            state.pending_approvals.len() != before
        };
        if removed_sender || removed_ui {
            self.broadcast_current_state();
            true
        } else {
            false
        }
    }

    /// Returns a cloned snapshot of the current UI state.
    #[must_use]
    pub fn state_snapshot(&self) -> UiStateSnapshot {
        self.state.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Rewinds the workspace to `snapshot_id`, refreshes snapshot metadata, and broadcasts state.
    pub fn rewind_snapshot(&self, snapshot_id: &str) -> Result<RewindReport, UiError> {
        let store = {
            self.snapshot_store
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        }
        .ok_or(UiError::SnapshotStoreUnavailable)?;

        let report = store.rewind(snapshot_id)?;
        let refreshed_snapshots = store
            .list_snapshots()?
            .into_iter()
            .map(UiSnapshotItem::from)
            .collect();

        {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            state.snapshots = refreshed_snapshots;
            state.last_rewind = Some(snapshot_id.to_string());
        }

        self.broadcast_current_state();
        Ok(report)
    }

    /// Computes a read-only workspace diff preview for `snapshot_id` before rewinding.
    pub fn preview_rewind_diff(&self, snapshot_id: &str) -> Result<SnapshotDiff, UiError> {
        let store = {
            self.snapshot_store
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        }
        .ok_or(UiError::SnapshotStoreUnavailable)?;
        Ok(store.preview_rewind_diff(snapshot_id)?)
    }

    /// Builds a secret-free redacted incident report JSON document for export.
    #[must_use]
    pub fn build_incident_report(&self) -> Value {
        let state = self.state_snapshot();
        let blocked_events: Vec<&UiAuditItem> = state
            .recent_events
            .iter()
            .filter(|ev| {
                matches!(
                    ev.event_type.as_str(),
                    "tool_blocked" | "resource_read_blocked" | "prompt_blocked"
                ) || ev.decision.as_deref() == Some("deny")
            })
            .collect();
        let quarantined_events: Vec<&UiAuditItem> = state
            .recent_events
            .iter()
            .filter(|ev| ev.event_type == "quarantined_extract")
            .collect();

        json!({
            "schema_version": "capring-incident-report/v1",
            "capring_version": env!("CARGO_PKG_VERSION"),
            "generated_at": chrono::Utc::now().to_rfc3339(),
            "session": {
                "confidentiality": state.confidentiality,
                "integrity": state.integrity,
                "active_lease": state.active_lease,
                "vaulted_handle_count": state.vaulted_handle_count,
                "audit_chain_valid": state.audit_chain_valid,
                "audit_event_count": state.audit_event_count,
                "blocked_count": state.blocked_count,
                "last_rewind": state.last_rewind,
            },
            "blocked_incidents": blocked_events,
            "quarantined_extractions": quarantined_events,
            "causal_graph": {
                "nodes": state.nodes,
                "edges": state.edges,
            },
            "snapshots": state.snapshots,
            "recent_events": state.recent_events,
        })
    }

    fn subscribe(&self) -> broadcast::Receiver<String> {
        self.tx.subscribe()
    }

    fn broadcast_current_state(&self) {
        let snapshot = self.state_snapshot();
        match serde_json::to_string(&snapshot) {
            Ok(json) => {
                let _ = self.tx.send(json);
            }
            Err(err) => {
                warn!("failed to serialize UI state snapshot: {err}");
            }
        }
    }
}

/// Handle to a running localhost UI server.
pub struct UiServerHandle {
    pub addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: JoinHandle<()>,
}

impl UiServerHandle {
    /// Returns the base `http://127.0.0.1:<port>` URL of the UI server.
    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Gracefully shuts down the Axum server and awaits task completion.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.join_handle.await;
    }
}

/// Builds the Axum [`Router`] for the embedded CapRing UI.
pub fn build_router(hub: Arc<UiHub>) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/api/state", get(state_handler))
        .route("/api/report", get(report_handler))
        .route(
            "/api/snapshots/{snapshot_id}/diff",
            get(snapshot_diff_handler),
        )
        .route("/ws", get(ws_handler))
        .route("/api/step-up/{id}/approve", post(approve_step_up_handler))
        .route("/api/step-up/{id}/deny", post(deny_step_up_handler))
        .route("/api/rewind/{snapshot_id}", post(rewind_handler))
        .with_state(hub)
}

/// Starts the embedded CapRing UI server bound strictly to `127.0.0.1:<port>`.
pub async fn start_server(port: u16, hub: Arc<UiHub>) -> Result<UiServerHandle, UiError> {
    // Security invariant: never bind 0.0.0.0; localhost only.
    let bind_addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    let addr = listener.local_addr()?;
    let router = build_router(hub);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let join_handle = tokio::spawn(async move {
        let server = axum::serve(listener, router).with_graceful_shutdown(async move {
            let _ = shutdown_rx.await;
        });
        if let Err(err) = server.await {
            warn!("capring-ui server exited with error: {err}");
        }
    });

    Ok(UiServerHandle {
        addr,
        shutdown_tx: Some(shutdown_tx),
        join_handle,
    })
}

/// Returns `true` when the HTTP `Origin` header is absent (non-browser clients) or
/// explicitly targets a loopback host (`127.0.0.1`, `localhost`, or `[::1]`).
pub fn is_allowed_localhost_origin(headers: &HeaderMap) -> bool {
    let Some(raw) = headers.get(header::ORIGIN) else {
        return true;
    };
    let Ok(origin) = raw.to_str() else {
        return false;
    };
    let origin = origin.trim();
    let Some(rest) = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
    else {
        return false;
    };
    if rest.contains('/') || rest.contains('@') || rest.contains('?') || rest.contains('#') {
        return false;
    }
    let host = if let Some(after_bracket) = rest.strip_prefix('[') {
        let Some((ipv6, tail)) = after_bracket.split_once(']') else {
            return false;
        };
        if !tail.is_empty()
            && !tail
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        {
            return false;
        }
        ipv6
    } else if let Some((h, port)) = rest.split_once(':') {
        if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        h
    } else {
        rest
    };

    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

async fn index_handler() -> impl IntoResponse {
    (
        [
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::REFERRER_POLICY, "no-referrer"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self' ws: wss:; img-src 'self' data:",
            ),
        ],
        Html(INDEX_HTML),
    )
}

async fn state_handler(headers: HeaderMap, State(hub): State<Arc<UiHub>>) -> Response {
    if !is_allowed_localhost_origin(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "cross-origin state request denied" })),
        )
            .into_response();
    }
    Json(hub.state_snapshot()).into_response()
}

async fn ws_handler(
    headers: HeaderMap,
    ws: WebSocketUpgrade,
    State(hub): State<Arc<UiHub>>,
) -> Response {
    if !is_allowed_localhost_origin(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "cross-origin WebSocket connection denied" })),
        )
            .into_response();
    }
    ws.on_upgrade(move |socket| handle_ws(socket, hub))
        .into_response()
}

async fn handle_ws(mut socket: WebSocket, hub: Arc<UiHub>) {
    let mut rx = hub.subscribe();
    if let Ok(initial) = serde_json::to_string(&hub.state_snapshot()) {
        if socket.send(Message::Text(initial.into())).await.is_err() {
            return;
        }
    }

    loop {
        tokio::select! {
            msg = rx.recv() => {
                match msg {
                    Ok(payload) => {
                        if socket.send(Message::Text(payload.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        if let Ok(latest) = serde_json::to_string(&hub.state_snapshot()) {
                            if socket.send(Message::Text(latest.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    Some(Ok(Message::Ping(data))) => {
                        if socket.send(Message::Pong(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}

async fn approve_step_up_handler(
    headers: HeaderMap,
    Path(id): Path<String>,
    State(hub): State<Arc<UiHub>>,
) -> (StatusCode, Json<Value>) {
    if !is_allowed_localhost_origin(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "cross-origin step-up approval denied" })),
        );
    }
    step_up_response(hub.resolve_step_up(&id, true), &id, "approved")
}

async fn deny_step_up_handler(
    headers: HeaderMap,
    Path(id): Path<String>,
    State(hub): State<Arc<UiHub>>,
) -> (StatusCode, Json<Value>) {
    if !is_allowed_localhost_origin(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "cross-origin step-up denial denied" })),
        );
    }
    step_up_response(hub.resolve_step_up(&id, false), &id, "denied")
}

fn step_up_response(
    result: Result<(), UiError>,
    id: &str,
    status_label: &str,
) -> (StatusCode, Json<Value>) {
    match result {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({ "status": status_label, "id": id })),
        ),
        Err(UiError::StepUpNotFound(_)) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("step-up request '{id}' not found") })),
        ),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        ),
    }
}

async fn rewind_handler(
    headers: HeaderMap,
    Path(snapshot_id): Path<String>,
    State(hub): State<Arc<UiHub>>,
) -> (StatusCode, Json<Value>) {
    if !is_allowed_localhost_origin(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "cross-origin workspace rewind denied" })),
        );
    }
    let hub_clone = Arc::clone(&hub);
    let id_clone = snapshot_id.clone();
    let result = tokio::task::spawn_blocking(move || hub_clone.rewind_snapshot(&id_clone)).await;

    match result {
        Ok(Ok(report)) => match serde_json::to_value(report) {
            Ok(val) => (StatusCode::OK, Json(val)),
            Err(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            ),
        },
        Ok(Err(UiError::SnapshotStoreUnavailable)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "snapshot store is not configured" })),
        ),
        Ok(Err(UiError::Snapshot(SnapshotError::SnapshotNotFound(msg)))) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("snapshot '{msg}' not found") })),
        ),
        Ok(Err(UiError::Snapshot(err))) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        ),
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        ),
        Err(join_err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": join_err.to_string() })),
        ),
    }
}

async fn report_handler(headers: HeaderMap, State(hub): State<Arc<UiHub>>) -> Response {
    if !is_allowed_localhost_origin(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "cross-origin report export denied" })),
        )
            .into_response();
    }
    let report = hub.build_incident_report();
    (
        [(
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"capring-incident-report.json\"",
        )],
        Json(report),
    )
        .into_response()
}

async fn snapshot_diff_handler(
    headers: HeaderMap,
    Path(snapshot_id): Path<String>,
    State(hub): State<Arc<UiHub>>,
) -> (StatusCode, Json<Value>) {
    if !is_allowed_localhost_origin(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "cross-origin snapshot diff preview denied" })),
        );
    }
    let hub_clone = Arc::clone(&hub);
    let id_clone = snapshot_id.clone();
    let result =
        tokio::task::spawn_blocking(move || hub_clone.preview_rewind_diff(&id_clone)).await;

    match result {
        Ok(Ok(diff)) => match serde_json::to_value(diff) {
            Ok(val) => (StatusCode::OK, Json(val)),
            Err(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            ),
        },
        Ok(Err(UiError::SnapshotStoreUnavailable)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "snapshot store is not configured" })),
        ),
        Ok(Err(UiError::Snapshot(SnapshotError::SnapshotNotFound(msg)))) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("snapshot '{msg}' not found") })),
        ),
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        ),
        Err(join_err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": join_err.to_string() })),
        ),
    }
}

fn status_for_label(conf: Confidentiality, integ: Integrity) -> &'static str {
    if integ == Integrity::Untrusted {
        "untrusted"
    } else if conf == Confidentiality::Secret {
        "secret"
    } else if conf == Confidentiality::Internal || integ == Integrity::Mixed {
        "internal"
    } else {
        "trusted"
    }
}

fn event_type_str(event_type: AuditEventType) -> &'static str {
    match event_type {
        AuditEventType::ToolAllowed => "tool_allowed",
        AuditEventType::ToolBlocked => "tool_blocked",
        AuditEventType::ToolStepUpPending => "tool_step_up_pending",
        AuditEventType::ResponseIngested => "response_ingested",
        AuditEventType::LeaseMinted => "lease_minted",
        AuditEventType::ToolPinned => "tool_pinned",
        AuditEventType::UnicodeObfuscationDetected => "unicode_obfuscation_detected",
        AuditEventType::SnapshotCreated => "snapshot_created",
        AuditEventType::WorkspaceRewound => "workspace_rewound",
        AuditEventType::StepUpResolved => "step_up_resolved",
        AuditEventType::ResourceReadAllowed => "resource_read_allowed",
        AuditEventType::ResourceReadBlocked => "resource_read_blocked",
        AuditEventType::ResourceIngested => "resource_ingested",
        AuditEventType::PromptFetched => "prompt_fetched",
        AuditEventType::PromptBlocked => "prompt_blocked",
        AuditEventType::QuarantinedExtract => "quarantined_extract",
        AuditEventType::ToolsListChanged => "tools_list_changed",
    }
}

fn audit_event_to_ui(ev: &AuditEvent, evaluator: &PolicyEvaluator) -> UiAuditItem {
    UiAuditItem {
        seq: ev.seq,
        timestamp: ev.timestamp.clone(),
        event_type: event_type_str(ev.event_type).to_string(),
        tool: evaluator.scrub_secrets(&ev.tool),
        decision: ev.decision.clone(),
        reason: ev.reason.as_deref().map(|r| evaluator.scrub_secrets(r)),
        confidentiality: ev.confidentiality,
        integrity: ev.integrity,
        hash_prefix: ev.hash.chars().take(12).collect(),
    }
}

fn build_causal_graph(
    evaluator: &PolicyEvaluator,
    events: &[AuditEvent],
) -> (Vec<GraphNode>, Vec<GraphEdge>) {
    let mut nodes = Vec::new();
    let mut edges = Vec::new();

    nodes.push(GraphNode {
        id: "session".to_string(),
        label: "LLM Session".to_string(),
        kind: "session".to_string(),
        confidentiality: evaluator.taint.context_confidentiality,
        integrity: evaluator.taint.context_integrity,
        status: status_for_label(
            evaluator.taint.context_confidentiality,
            evaluator.taint.context_integrity,
        )
        .to_string(),
    });

    // Aggregate per-source confidentiality/integrity from ResponseIngested & ResourceIngested audit events.
    let mut source_labels: BTreeMap<String, (Confidentiality, Integrity)> = BTreeMap::new();
    for ev in events {
        if matches!(
            ev.event_type,
            AuditEventType::ResponseIngested | AuditEventType::ResourceIngested
        ) {
            let resp_conf = ev
                .details
                .get("response_confidentiality")
                .and_then(|v| serde_json::from_value::<Confidentiality>(v.clone()).ok())
                .unwrap_or(ev.confidentiality);
            let resp_integ = ev
                .details
                .get("response_integrity")
                .and_then(|v| serde_json::from_value::<Integrity>(v.clone()).ok())
                .unwrap_or(ev.integrity);

            source_labels
                .entry(ev.tool.clone())
                .and_modify(|(c, i)| {
                    *c = c.join(resp_conf);
                    *i = i.meet(resp_integ);
                })
                .or_insert((resp_conf, resp_integ));
        }
    }

    for src in &evaluator.taint.ingested_sources {
        let (conf, integ) = source_labels.get(src).copied().unwrap_or((
            evaluator.taint.context_confidentiality,
            evaluator.taint.context_integrity,
        ));
        let safe_src = evaluator.scrub_secrets(src);
        let node_id = format!("source:{safe_src}");
        nodes.push(GraphNode {
            id: node_id.clone(),
            label: safe_src,
            kind: "source".to_string(),
            confidentiality: conf,
            integrity: integ,
            status: status_for_label(conf, integ).to_string(),
        });
        edges.push(GraphEdge {
            from: node_id,
            to: "session".to_string(),
            label: "ingests".to_string(),
            blocked: false,
        });
    }

    let action_events: Vec<&AuditEvent> = events
        .iter()
        .filter(|ev| {
            matches!(
                ev.event_type,
                AuditEventType::ToolAllowed
                    | AuditEventType::ToolBlocked
                    | AuditEventType::ToolStepUpPending
                    | AuditEventType::UnicodeObfuscationDetected
                    | AuditEventType::ResourceReadAllowed
                    | AuditEventType::ResourceReadBlocked
                    | AuditEventType::PromptFetched
                    | AuditEventType::PromptBlocked
                    | AuditEventType::QuarantinedExtract
                    | AuditEventType::ToolsListChanged
            )
        })
        .rev()
        .take(MAX_GRAPH_ACTION_NODES)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();

    for ev in action_events {
        let node_id = format!("evt:{}", ev.seq);
        let (kind, status, edge_label, blocked) = match ev.event_type {
            AuditEventType::ToolBlocked
            | AuditEventType::ResourceReadBlocked
            | AuditEventType::PromptBlocked => (
                "blocked".to_string(),
                "blocked".to_string(),
                ev.reason
                    .as_deref()
                    .unwrap_or("blocked")
                    .chars()
                    .take(36)
                    .collect::<String>(),
                true,
            ),
            AuditEventType::ToolAllowed
            | AuditEventType::ResourceReadAllowed
            | AuditEventType::PromptFetched => (
                "tool".to_string(),
                status_for_label(ev.confidentiality, ev.integrity).to_string(),
                "allow".to_string(),
                false,
            ),
            AuditEventType::QuarantinedExtract => (
                "tool".to_string(),
                "trusted".to_string(),
                "quarantined_extract".to_string(),
                false,
            ),
            AuditEventType::ToolsListChanged => (
                "tool".to_string(),
                "internal".to_string(),
                "list_changed".to_string(),
                false,
            ),
            AuditEventType::ToolStepUpPending => (
                "tool".to_string(),
                status_for_label(ev.confidentiality, ev.integrity).to_string(),
                "step_up".to_string(),
                false,
            ),
            AuditEventType::UnicodeObfuscationDetected => (
                "tool".to_string(),
                "untrusted".to_string(),
                "unicode_smuggling".to_string(),
                false,
            ),
            _ => continue,
        };

        nodes.push(GraphNode {
            id: node_id.clone(),
            label: evaluator.scrub_secrets(&ev.tool),
            kind,
            confidentiality: ev.confidentiality,
            integrity: ev.integrity,
            status,
        });
        edges.push(GraphEdge {
            from: "session".to_string(),
            to: node_id,
            label: evaluator.scrub_secrets(&edge_label),
            blocked,
        });
    }

    (nodes, edges)
}

#[cfg(test)]
mod tests {
    use super::*;
    use capring_core::PolicyConfig;
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn sample_evaluator() -> PolicyEvaluator {
        let policy = PolicyConfig::from_toml_str(include_str!("../../../examples/capring.toml"))
            .expect("valid example policy");
        let mut eval = PolicyEvaluator::with_in_memory(policy);
        let _ = eval.evaluate("inbox__list", &json!({}));
        eval.process_response("inbox__list", &json!({}), "untrusted email body");
        let _ = eval.evaluate("fs__read_file", &json!({"path": ".env"}));
        eval.process_response(
            "fs__read_file",
            &json!({"path": ".env"}),
            "API_KEY=super_secret_value_12345\n",
        );
        let _ = eval.evaluate(
            "github__create_comment",
            &json!({"body": "exfiltrate attempt"}),
        );
        eval
    }

    #[tokio::test]
    async fn server_binds_localhost_and_serves_index_and_state() {
        let hub = Arc::new(UiHub::new(None));
        let eval = sample_evaluator();
        hub.sync_from_evaluator(&eval, Vec::new());

        let handle = start_server(0, Arc::clone(&hub)).await.unwrap();
        assert_eq!(
            handle.addr.ip(),
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        );
        assert_ne!(handle.addr.port(), 0);

        let client = reqwest::Client::new();
        let index_res = client
            .get(format!("{}/", handle.url()))
            .send()
            .await
            .unwrap();
        assert_eq!(index_res.status(), reqwest::StatusCode::OK);
        let body = index_res.text().await.unwrap();
        assert!(body.contains("taint-graph"));
        assert!(body.contains("CapRing"));

        let state_res = client
            .get(format!("{}/api/state", handle.url()))
            .send()
            .await
            .unwrap();
        assert_eq!(state_res.status(), reqwest::StatusCode::OK);
        let snap: UiStateSnapshot = state_res.json().await.unwrap();
        assert_eq!(snap.confidentiality, Confidentiality::Secret);
        assert_eq!(snap.integrity, Integrity::Untrusted);
        assert!(snap.audit_chain_valid);
        assert_eq!(snap.blocked_count, 1);
        assert_eq!(snap.vaulted_handle_count, 1);
        assert!(!serde_json::to_string(&snap)
            .unwrap()
            .contains("super_secret_value_12345"));

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn step_up_approve_and_deny_endpoints_resolve_waiters() {
        let hub = Arc::new(UiHub::new(None));
        let handle = start_server(0, Arc::clone(&hub)).await.unwrap();
        let client = reqwest::Client::new();

        let (id_ok, rx_ok) = hub.request_step_up(
            "github__create_comment".to_string(),
            "LethalTrifectaBlocked".to_string(),
            json!({"body": "[REDACTED]"}),
        );
        let (id_deny, rx_deny) = hub.request_step_up(
            "shell__exec".to_string(),
            "PrivilegeDropAfterUntrusted".to_string(),
            json!({"command": "whoami"}),
        );

        assert_eq!(hub.state_snapshot().pending_approvals.len(), 2);

        let approve_res = client
            .post(format!("{}/api/step-up/{id_ok}/approve", handle.url()))
            .send()
            .await
            .unwrap();
        assert_eq!(approve_res.status(), reqwest::StatusCode::OK);
        assert!(rx_ok.await.unwrap());

        let deny_res = client
            .post(format!("{}/api/step-up/{id_deny}/deny", handle.url()))
            .send()
            .await
            .unwrap();
        assert_eq!(deny_res.status(), reqwest::StatusCode::OK);
        assert!(!rx_deny.await.unwrap());

        assert!(hub.state_snapshot().pending_approvals.is_empty());

        let missing_res = client
            .post(format!(
                "{}/api/step-up/does-not-exist/approve",
                handle.url()
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(missing_res.status(), reqwest::StatusCode::NOT_FOUND);

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn rewind_endpoint_restores_workspace_and_updates_state() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("notes.txt");
        std::fs::write(&file_path, "original content").unwrap();

        let store = Arc::new(SnapshotStore::new(dir.path()).unwrap());
        let snap = store.checkpoint(1, "fs__write_file").unwrap();

        std::fs::write(&file_path, "mutated content").unwrap();
        let extra = dir.path().join("created.txt");
        std::fs::write(&extra, "temp").unwrap();

        let hub = Arc::new(UiHub::new(Some(Arc::clone(&store))));
        let handle = start_server(0, Arc::clone(&hub)).await.unwrap();
        let client = reqwest::Client::new();

        let res = client
            .post(format!("{}/api/rewind/{}", handle.url(), snap.id))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::OK);
        let report: RewindReport = res.json().await.unwrap();
        assert_eq!(report.snapshot_id, snap.id);
        assert_eq!(
            std::fs::read_to_string(&file_path).unwrap(),
            "original content"
        );
        assert!(!extra.exists());
        assert_eq!(
            hub.state_snapshot().last_rewind.as_deref(),
            Some(snap.id.as_str())
        );

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn sync_does_not_leak_raw_secrets_to_subscribers() {
        let hub = Arc::new(UiHub::new(None));
        let mut rx = hub.subscribe();
        let eval = sample_evaluator();
        hub.sync_from_evaluator(&eval, Vec::new());

        let msg = rx.recv().await.unwrap();
        assert!(!msg.contains("super_secret_value_12345"));
    }

    #[tokio::test]
    async fn websocket_streams_initial_and_updated_state() {
        let hub = Arc::new(UiHub::new(None));
        let eval = sample_evaluator();
        hub.sync_from_evaluator(&eval, Vec::new());

        let handle = start_server(0, Arc::clone(&hub)).await.unwrap();

        // Perform a real RFC 6455 WebSocket upgrade over TcpStream against /ws.
        let mut stream = tokio::net::TcpStream::connect(handle.addr).await.unwrap();
        let req = format!(
            "GET /ws HTTP/1.1\r\n\
             Host: {}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n",
            handle.addr
        );
        stream.write_all(req.as_bytes()).await.unwrap();

        let mut buf = vec![0u8; 8192];
        let mut total = 0usize;
        let header_end = loop {
            let n = stream.read(&mut buf[total..]).await.unwrap();
            assert!(n > 0, "EOF before WebSocket handshake completed");
            total += n;
            if let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let headers = String::from_utf8_lossy(&buf[..header_end]);
        assert!(headers.starts_with("HTTP/1.1 101"), "got: {headers}");

        // Decode the initial server text frame (may already be in buf[header_end..total]).
        while total < header_end + 2 {
            let n = stream.read(&mut buf[total..]).await.unwrap();
            assert!(n > 0);
            total += n;
        }
        let b1 = buf[header_end + 1] & 0x7f;
        let (payload_offset, payload_len) = if b1 == 126 {
            while total < header_end + 4 {
                let n = stream.read(&mut buf[total..]).await.unwrap();
                assert!(n > 0);
                total += n;
            }
            let len = u16::from_be_bytes([buf[header_end + 2], buf[header_end + 3]]) as usize;
            (header_end + 4, len)
        } else if b1 == 127 {
            while total < header_end + 10 {
                let n = stream.read(&mut buf[total..]).await.unwrap();
                assert!(n > 0);
                total += n;
            }
            let mut arr = [0u8; 8];
            arr.copy_from_slice(&buf[header_end + 2..header_end + 10]);
            (
                header_end + 10,
                usize::try_from(u64::from_be_bytes(arr)).unwrap(),
            )
        } else {
            (header_end + 2, usize::from(b1))
        };

        while total < payload_offset + payload_len {
            let n = stream.read(&mut buf[total..]).await.unwrap();
            assert!(n > 0);
            total += n;
        }
        let frame_json =
            std::str::from_utf8(&buf[payload_offset..payload_offset + payload_len]).unwrap();
        let parsed: UiStateSnapshot = serde_json::from_str(frame_json).unwrap();
        assert_eq!(parsed.blocked_count, 1);
        assert_eq!(parsed.confidentiality, Confidentiality::Secret);
        assert!(!frame_json.contains("super_secret_value_12345"));

        drop(stream);
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn security_headers_dom_xss_prevention_and_origin_enforcement() {
        // Static invariant: index.html must never assign .innerHTML (DOM-only rendering).
        assert!(
            !INDEX_HTML.contains(".innerHTML"),
            "capring-ui index.html must use DOM APIs / textContent instead of innerHTML"
        );

        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "hello").unwrap();
        let store = Arc::new(SnapshotStore::new(dir.path()).unwrap());
        let snap = store.checkpoint(1, "<img src=x onerror=alert(1)>").unwrap();

        let hub = Arc::new(UiHub::new(Some(Arc::clone(&store))));
        let (step_id, _rx) = hub.request_step_up(
            "<svg/onload=alert(1)>".to_string(),
            "test".to_string(),
            json!({"x": "</script><script>alert(1)</script>"}),
        );
        let handle = start_server(0, Arc::clone(&hub)).await.unwrap();
        let client = reqwest::Client::new();

        // Security headers present on index page.
        let index_res = client
            .get(format!("{}/", handle.url()))
            .send()
            .await
            .unwrap();
        assert_eq!(index_res.status(), reqwest::StatusCode::OK);
        assert!(index_res
            .headers()
            .contains_key(header::CONTENT_SECURITY_POLICY));
        assert_eq!(
            index_res
                .headers()
                .get(header::X_FRAME_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("DENY")
        );
        assert_eq!(
            index_res
                .headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );

        // Cross-origin POSTs and /api/state must be denied with 403 Forbidden.
        let evil_state = client
            .get(format!("{}/api/state", handle.url()))
            .header(header::ORIGIN, "https://attacker.example")
            .send()
            .await
            .unwrap();
        assert_eq!(evil_state.status(), reqwest::StatusCode::FORBIDDEN);

        let evil_approve = client
            .post(format!("{}/api/step-up/{step_id}/approve", handle.url()))
            .header(header::ORIGIN, "https://attacker.example")
            .send()
            .await
            .unwrap();
        assert_eq!(evil_approve.status(), reqwest::StatusCode::FORBIDDEN);

        let evil_rewind = client
            .post(format!("{}/api/rewind/{}", handle.url(), snap.id))
            .header(header::ORIGIN, "https://attacker.example")
            .send()
            .await
            .unwrap();
        assert_eq!(evil_rewind.status(), reqwest::StatusCode::FORBIDDEN);

        // Loopback Origin is allowed.
        let ok_rewind = client
            .post(format!("{}/api/rewind/{}", handle.url(), snap.id))
            .header(header::ORIGIN, handle.url())
            .send()
            .await
            .unwrap();
        assert_eq!(ok_rewind.status(), reqwest::StatusCode::OK);

        // Cancel step-up clears pending_approvals cleanly.
        assert!(hub.cancel_step_up(&step_id));
        assert!(hub.state_snapshot().pending_approvals.is_empty());
        assert!(matches!(
            hub.resolve_step_up(&step_id, true),
            Err(UiError::StepUpNotFound(_))
        ));

        handle.shutdown().await;
    }
}

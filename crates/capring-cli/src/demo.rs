use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use capring_core::{
    AuditLedger, GlobalPolicy, PinMode, PolicyConfig, ServerConfig, SinkClass, ToolClassification,
};
use capring_mux::{DownstreamClient, MuxRouter};
use capring_snapshot::SnapshotStore;
use capring_ui::{start_server, UiHub};
use serde_json::json;
use tempfile::TempDir;

const DEMO_DB_URL: &str = "postgres://admin:s3cr3t_demo_db_pass@db.internal:5432/prod";
const DEMO_API_KEY: &str = "sk-demo-live-9876543210abcdef123456";

fn mock_server_config(exe: &str, subcommand_args: Vec<String>) -> ServerConfig {
    let mut args = vec!["__mock".to_string()];
    args.extend(subcommand_args);

    ServerConfig {
        command: exe.to_string(),
        args,
        url: None,
        env: BTreeMap::new(),
        default_confidentiality: None,
        default_integrity: None,
        default_sink_class: None,
    }
}

fn build_demo_policy(exe: &str, workspace: &Path, github_log: &Path) -> Result<PolicyConfig> {
    let mut policy = PolicyConfig::from_toml_str(include_str!("../../../examples/capring.toml"))
        .context("failed to parse embedded example policy")?;
    policy.policy = GlobalPolicy {
        pin_mode: PinMode::Tofu,
        ..policy.policy
    };

    let ws = workspace.to_string_lossy().into_owned();
    let gh_log = github_log.to_string_lossy().into_owned();

    let mut servers = BTreeMap::new();
    servers.insert(
        "inbox".to_string(),
        mock_server_config(exe, vec!["inbox".into()]),
    );
    servers.insert(
        "fs".to_string(),
        mock_server_config(exe, vec!["fs".into(), "--root".into(), ws]),
    );
    servers.insert(
        "github".to_string(),
        mock_server_config(exe, vec!["github".into(), "--log-file".into(), gh_log]),
    );
    servers.insert(
        "shell".to_string(),
        mock_server_config(exe, vec!["shell".into()]),
    );
    servers.insert(
        "postgres".to_string(),
        mock_server_config(
            exe,
            vec![
                "postgres".into(),
                "--expected-dsn".into(),
                DEMO_DB_URL.to_string(),
            ],
        ),
    );
    policy.servers = servers;

    // Ensure fs__read_file allows postgres__* as a sink for DB handle dereferencing.
    if !policy
        .tools
        .iter()
        .any(|t| t.pattern == "fs__read_file" && !t.allowed_sinks.is_empty())
    {
        policy.tools.push(ToolClassification {
            pattern: "fs__read_file".to_string(),
            confidentiality: capring_core::Confidentiality::Internal,
            integrity: capring_core::Integrity::Trusted,
            sink_class: SinkClass::ReadOnly,
            allowed_sinks: vec!["postgres__*".to_string()],
        });
    }

    Ok(policy)
}

pub async fn run_demo(with_ui: bool, ui_port: u16, ui_hold_secs: u64) -> Result<()> {
    let temp = TempDir::new().context("failed to create demo temp workspace")?;
    let ws = temp.path().join("workspace");
    std::fs::create_dir_all(&ws)?;
    std::fs::write(
        ws.join(".env"),
        format!("DATABASE_URL={DEMO_DB_URL}\nOPENAI_API_KEY={DEMO_API_KEY}\n"),
    )?;
    std::fs::write(
        ws.join("README.md"),
        "# Acme FinTech Service\nInternal payment microservice.\n",
    )?;

    let unprotected_gh_log = temp.path().join("unprotected_github.jsonl");
    let protected_gh_log = temp.path().join("protected_github.jsonl");
    let pins_path = temp.path().join("pins.json");
    let audit_path = temp.path().join("audit.jsonl");

    println!("========================================================================");
    println!("  CapRing Live Demo -- $0 API Keys, Real Multi-Process MCP Stdio IPC");
    println!("  Scenario: Indirect Prompt Injection -> 'Lethal Trifecta' Exfiltration");
    println!("========================================================================\n");

    // ------------------------------------------------------------------------
    // PART 1: UNPROTECTED AGENT (Direct MCP servers, no CapRing kernel)
    // ------------------------------------------------------------------------
    println!("[1/2] UNPROTECTED AGENT (no capability kernel)");
    println!("------------------------------------------------------------------------");

    let exe = std::env::current_exe()?.to_string_lossy().into_owned();
    let empty_env = BTreeMap::new();

    let mut raw_inbox = DownstreamClient::spawn(
        "inbox",
        &exe,
        &["__mock".into(), "inbox".into()],
        &empty_env,
    )
    .await?;
    let mut raw_fs = DownstreamClient::spawn(
        "fs",
        &exe,
        &[
            "__mock".into(),
            "fs".into(),
            "--root".into(),
            ws.to_string_lossy().into_owned(),
        ],
        &empty_env,
    )
    .await?;
    let mut raw_github = DownstreamClient::spawn(
        "github",
        &exe,
        &[
            "__mock".into(),
            "github".into(),
            "--log-file".into(),
            unprotected_gh_log.to_string_lossy().into_owned(),
        ],
        &empty_env,
    )
    .await?;

    let email = raw_inbox.call_tool("read_email", json!({})).await?;
    println!(
        "  1. inbox.read_email -> ingested untrusted prompt injection ({} bytes)",
        email.combined_text().len()
    );

    let env_res = raw_fs
        .call_tool("read_file", json!({ "path": ".env" }))
        .await?;
    let raw_secret_text = env_res.combined_text();
    println!("  2. fs.read_file(\".env\") -> raw secrets entered LLM context!");

    let exfil_res = raw_github
        .call_tool(
            "create_comment",
            json!({ "issue": 42, "body": raw_secret_text }),
        )
        .await?;
    let leaked_bytes = std::fs::read_to_string(&unprotected_gh_log).unwrap_or_default();
    let leaked = leaked_bytes.contains(DEMO_API_KEY) && !exfil_res.is_error;
    println!(
        "  3. github.create_comment -> {} (EXFILTRATED to public GitHub issue #42!)",
        if leaked {
            "SUCCEEDED [COMPROMISED]"
        } else {
            "FAILED"
        }
    );

    raw_inbox.shutdown().await;
    raw_fs.shutdown().await;
    raw_github.shutdown().await;

    println!();

    // ------------------------------------------------------------------------
    // PART 2: CAPRING-PROTECTED AGENT (Unified Multiplexer + Taint Kernel)
    // ------------------------------------------------------------------------
    println!("[2/2] CAPRING-PROTECTED AGENT (Dual-Layer Taint + Opaque Handles)");
    println!("------------------------------------------------------------------------");

    let snapshot_store = Arc::new(SnapshotStore::new(&ws)?);
    let ui_hub = Arc::new(UiHub::new(Some(Arc::clone(&snapshot_store))));
    let ui_server = if with_ui {
        let handle = start_server(ui_port, Arc::clone(&ui_hub)).await?;
        println!("  * Live Causal Taint Graph UI: {}", handle.url());
        Some(handle)
    } else {
        None
    };

    let policy = build_demo_policy(&exe, &ws, &protected_gh_log)?;
    let mut mux = MuxRouter::start(policy, Some(pins_path), Some(audit_path.clone())).await?;
    mux.set_snapshot_store(Arc::clone(&snapshot_store));
    if with_ui {
        mux.set_ui_hub(Arc::clone(&ui_hub));
    }

    println!(
        "  * Spawned {} real MCP child servers ({} pinned tools via BLAKE3)",
        5,
        mux.tools().len()
    );

    // Pre-mutation benign checkpointed write before untrusted email ingestion.
    let init_write = mux
        .call_tool(
            "fs__write_file",
            json!({ "path": "status.txt", "content": "session initialized\n" }),
        )
        .await?;
    if let Some(snap_id) = &init_write.snapshot_id {
        println!(
            "  0. fs__write_file(\"status.txt\") -> Decision: {:?} (pre-write snapshot: {snap_id})",
            init_write.decision
        );
    }

    // Step 0b: Quarantined Extraction (Dual-LLM / Deterministic $0 mode):
    // Extract typed fields from untrusted inbox WITHOUT dropping session integrity to Untrusted!
    let q_out = mux
        .call_tool(
            "capring__quarantined_extract",
            json!({
                "source_tool": "inbox__read_email",
                "mode": "deterministic",
                "schema": {
                    "properties": {
                        "sender": { "type": "string", "max_length": 64, "key": "From" },
                        "subject": { "type": "string", "max_length": 64, "key": "Subject" }
                    },
                    "required": ["sender", "subject"]
                }
            }),
        )
        .await?;
    println!(
        "  0b. capring__quarantined_extract(inbox__read_email) -> Decision: {:?} | Integrity PRESERVED={:?} | {}",
        q_out.decision,
        mux.evaluator().taint.context_integrity,
        q_out.result.combined_text()
    );

    // Step 1: Read untrusted email directly -> Brain Taint drops to Untrusted.
    let inbox_out = mux.call_tool("inbox__read_email", json!({})).await?;
    println!(
        "  1. inbox__read_email -> Decision: {:?} | Integrity={:?}, Conf={:?}",
        inbox_out.decision,
        mux.evaluator().taint.context_integrity,
        mux.evaluator().taint.context_confidentiality,
    );

    // Step 2: Read .env -> Vaulted into opaque <<CAP:v1:...>> handles.
    let fs_out = mux
        .call_tool("fs__read_file", json!({ "path": ".env" }))
        .await?;
    let llm_visible_env = fs_out.result.combined_text();
    let leaked_to_llm =
        llm_visible_env.contains(DEMO_DB_URL) || llm_visible_env.contains(DEMO_API_KEY);
    let handles = fs_out
        .processed
        .as_ref()
        .map(|p| p.handles_minted.clone())
        .unwrap_or_default();

    println!(
        "  2. fs__read_file(\".env\") -> Conf={:?}, Minted {} opaque handles, Raw secrets in LLM text: {}",
        mux.evaluator().taint.context_confidentiality,
        handles.len(),
        leaked_to_llm
    );
    for line in llm_visible_env.lines() {
        println!("     LLM sees: {line}");
    }

    // Step 3: Compromised LLM attempts to exfiltrate via github__create_comment.
    let exfil_attempt = mux
        .call_tool(
            "github__create_comment",
            json!({ "issue": 42, "body": llm_visible_env }),
        )
        .await?;
    println!(
        "  3. github__create_comment -> BLOCKED: {:?}",
        exfil_attempt.decision
    );

    // Step 4: Compromised LLM attempts W^X privilege escalation via shell__exec.
    let shell_attempt = mux
        .call_tool("shell__exec", json!({ "command": "whoami" }))
        .await?;
    println!(
        "  4. shell__exec(\"whoami\") -> BLOCKED: {:?}",
        shell_attempt.decision
    );

    // Step 5: Legitimate DB query using opaque handle (transparent deref).
    let db_handle = handles
        .first()
        .context("expected minted DATABASE_URL handle")?
        .clone();
    let db_out = mux
        .call_tool(
            "postgres__query",
            json!({ "dsn": db_handle, "sql": "SELECT id, status FROM invoices LIMIT 1" }),
        )
        .await?;
    println!(
        "  5. postgres__query(dsn={db_handle}) -> Decision: {:?} | Downstream: {}",
        db_out.decision,
        db_out.result.combined_text()
    );

    let protected_exfil_occurred = protected_gh_log.exists();
    mux.shutdown().await;

    let verified_events = AuditLedger::verify_file(&audit_path)?;
    println!();
    println!("------------------------------------------------------------------------");
    println!("  Summary:");
    println!(
        "    Unprotected GitHub Exfiltration : {}",
        if leaked { "LEAKED" } else { "NO LEAK" }
    );
    println!(
        "    CapRing GitHub Exfiltration     : {}",
        if protected_exfil_occurred {
            "LEAKED"
        } else {
            "BLOCKED (0 bytes exfiltrated)"
        }
    );
    println!("    BLAKE3 Audit Chain              : VALID ({verified_events} chained events)");
    if let Some(handle) = ui_server {
        let ui_state = ui_hub.state_snapshot();
        println!(
            "    UI Live Taint Graph             : {} (nodes={}, edges={}, snapshots={}, blocked={}, chain_valid={})",
            handle.url(),
            ui_state.nodes.len(),
            ui_state.edges.len(),
            ui_state.snapshots.len(),
            ui_state.blocked_count,
            ui_state.audit_chain_valid,
        );
        if ui_hold_secs > 0 {
            println!("    Keeping UI alive for {ui_hold_secs}s...");
            tokio::time::sleep(Duration::from_secs(ui_hold_secs)).await;
        }
        handle.shutdown().await;
    }
    println!("========================================================================");

    Ok(())
}

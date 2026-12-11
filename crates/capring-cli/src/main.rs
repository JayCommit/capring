mod demo;
mod doctor;
mod init;
mod replay;

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use capring_core::{AuditLedger, PinMode, PinStore, PolicyConfig, ToolSchema};
use capring_mux::{serve_stdio, start_http_server, DownstreamClient, MuxRouter};
use capring_snapshot::SnapshotStore;
use capring_ui::{start_server, UiHub};
use clap::{Parser, Subcommand};
use tokio::sync::Mutex;

#[derive(Debug, Parser)]
#[command(
    name = "capring",
    version,
    about = "CapRing: Deterministic Unified MCP Capability Kernel"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the MCP multiplexer proxy (stdio or Streamable HTTP/SSE)
    Proxy {
        /// Path to capring.toml policy configuration
        #[arg(long, default_value = "examples/capring.toml")]
        config: PathBuf,
        /// Path to BLAKE3 tool-schema pin store
        #[arg(long, default_value = ".capring/pins.json")]
        pins: PathBuf,
        /// Path to tamper-evident BLAKE3 audit ledger JSONL file
        #[arg(long)]
        audit_log: Option<PathBuf>,
        /// Workspace root for pre-mutation BLAKE3 snapshots & rollback
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Optional localhost port for the embedded Live Causal Taint Graph UI
        #[arg(long)]
        ui_port: Option<u16>,
        /// Optional localhost port for Streamable HTTP/SSE upstream MCP transport
        #[arg(long)]
        http_port: Option<u16>,
    },
    /// Run a $0 side-by-side Lethal Trifecta attack simulation
    Demo {
        /// Launch the embedded localhost Live Causal Taint Graph UI alongside the demo
        #[arg(long)]
        ui: bool,
        /// Port for the embedded UI server (0 selects an ephemeral port)
        #[arg(long, default_value_t = 8787)]
        ui_port: u16,
        /// Seconds to keep the UI server open after the demo finishes
        #[arg(long, default_value_t = 0)]
        ui_hold_secs: u64,
    },
    /// Inspect and wrap an existing MCP JSON config (Claude/OpenClaw/Cursor/Grok/Codex)
    Init {
        /// Path to existing MCP client JSON config
        #[arg(long)]
        config: PathBuf,
        /// Output path for the generated capring.toml policy
        #[arg(long, default_value = "capring.toml")]
        out: PathBuf,
        /// Path to BLAKE3 tool-schema pin store
        #[arg(long, default_value = ".capring/pins.json")]
        pins: PathBuf,
        /// Optional audit log path passed into the wrapped capring proxy entry
        #[arg(long)]
        audit_log: Option<PathBuf>,
        /// Optional workspace path passed into the wrapped capring proxy entry
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Preview generated capring.toml and wrapped MCP JSON without writing files
        #[arg(long)]
        dry_run: bool,
    },
    /// Replay a recorded BLAKE3-verified causal session from an audit ledger
    Replay {
        /// Path to the audit ledger JSONL file
        audit_log: PathBuf,
        /// Optionally rewind the workspace to the pre-mutation snapshot for <turn_id>
        #[arg(long)]
        rewind: Option<u64>,
        /// Workspace root for --rewind
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Verify integrity of a BLAKE3 hash-chained audit ledger JSONL file
    AuditVerify {
        /// Path to the audit ledger JSONL file
        path: PathBuf,
    },
    /// Manage BLAKE3 tool-schema pins
    Pins {
        #[command(subcommand)]
        action: PinsAction,
    },
    /// Validate capring.toml, test downstream MCP connectivity, verify BLAKE3 pins, and inspect client configs
    Doctor {
        /// Path to capring.toml policy configuration
        #[arg(long, default_value = "examples/capring.toml")]
        config: PathBuf,
        /// Path to BLAKE3 tool-schema pin store
        #[arg(long, default_value = ".capring/pins.json")]
        pins: PathBuf,
        /// Optional MCP client JSON config path to check for CapRing wrapping
        #[arg(long)]
        client_config: Option<PathBuf>,
        /// Skip spawning/connecting downstream MCP servers (static checks only)
        #[arg(long)]
        skip_connect: bool,
        /// Emit machine-readable JSON report
        #[arg(long)]
        json: bool,
    },
    /// Hidden embedded mock MCP server runner for standalone demo execution
    #[command(name = "__mock", hide = true)]
    Mock {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
}

#[derive(Debug, Subcommand)]
enum PinsAction {
    /// List recorded tool pins
    List {
        #[arg(long, default_value = ".capring/pins.json")]
        pins: PathBuf,
    },
    /// Verify live downstream tool schemas against recorded pins
    Verify {
        #[arg(long, default_value = "examples/capring.toml")]
        config: PathBuf,
        #[arg(long, default_value = ".capring/pins.json")]
        pins: PathBuf,
    },
    /// Record/update tool pins from live downstream servers
    Update {
        #[arg(long, default_value = "examples/capring.toml")]
        config: PathBuf,
        #[arg(long, default_value = ".capring/pins.json")]
        pins: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    if let Commands::Mock { args } = cli.command {
        let iter = std::iter::once(OsString::from("capring-mock-mcp")).chain(args);
        return capring_mock_mcp::run_from_args(iter);
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    match cli.command {
        Commands::Proxy {
            config,
            pins,
            audit_log,
            workspace,
            ui_port,
            http_port,
        } => {
            let policy = PolicyConfig::from_file(&config)
                .with_context(|| format!("failed to load policy config '{}'", config.display()))?;
            let mut router = MuxRouter::start(policy, Some(pins), audit_log).await?;

            let snapshot_store = match workspace {
                Some(ws) => {
                    let store = Arc::new(SnapshotStore::new(&ws)?);
                    router.set_snapshot_store(Arc::clone(&store));
                    Some(store)
                }
                None => None,
            };

            let ui_handle = if let Some(port) = ui_port {
                let hub = Arc::new(UiHub::new(snapshot_store));
                let handle = start_server(port, Arc::clone(&hub)).await?;
                eprintln!("CapRing UI listening on {}", handle.url());
                router.set_ui_hub(hub);
                Some(handle)
            } else {
                None
            };

            if let Some(port) = http_port {
                let shared_router = Arc::new(Mutex::new(router));
                let http_handle = start_http_server(port, Arc::clone(&shared_router)).await?;
                eprintln!("CapRing MCP HTTP/SSE listening on {}", http_handle.url());
                tokio::signal::ctrl_c().await?;
                http_handle.shutdown().await;
                let mut router = shared_router.lock().await;
                router.shutdown().await;
            } else {
                let res = serve_stdio(&mut router).await;
                router.shutdown().await;
                res?;
            }

            if let Some(handle) = ui_handle {
                handle.shutdown().await;
            }
        }
        Commands::Demo {
            ui,
            ui_port,
            ui_hold_secs,
        } => {
            demo::run_demo(ui, ui_port, ui_hold_secs).await?;
        }
        Commands::AuditVerify { path } => {
            let count = AuditLedger::verify_file(&path).with_context(|| {
                format!("audit chain verification failed for '{}'", path.display())
            })?;
            println!("BLAKE3 Audit Chain: VALID ({count} events)");
        }
        Commands::Pins { action } => match action {
            PinsAction::List { pins } => {
                let store = PinStore::load(&pins)?;
                if store.pins().is_empty() {
                    println!("No pins recorded in '{}'.", pins.display());
                } else {
                    for (tool, hash) in store.pins() {
                        println!("{tool}  {hash}");
                    }
                }
            }
            PinsAction::Verify { config, pins } => {
                let policy = PolicyConfig::from_file(&config)?;
                let store = PinStore::load(&pins)?;
                let mut verified = 0usize;
                let mut failures = Vec::new();

                for (server_name, server_cfg) in &policy.servers {
                    let mut client =
                        DownstreamClient::connect_from_config(server_name, server_cfg).await?;
                    for tool in client.tools() {
                        let schema = ToolSchema {
                            server: server_name.clone(),
                            name: tool.name.clone(),
                            description: tool.description.clone(),
                            input_schema: tool.input_schema.clone(),
                        };
                        if let Err(err) = store.verify(&schema) {
                            failures.push(err.to_string());
                        } else {
                            verified += 1;
                        }
                    }
                    client.shutdown().await;
                }

                if !failures.is_empty() {
                    for f in &failures {
                        eprintln!("PIN MISMATCH: {f}");
                    }
                    bail!("{} tool pin verification failure(s)", failures.len());
                }
                println!(
                    "All {verified} tool pins verified against '{}'.",
                    pins.display()
                );
            }
            PinsAction::Update { config, pins } => {
                let policy = PolicyConfig::from_file(&config)?;
                let mut store = PinStore::new();
                let mut count = 0usize;

                for (server_name, server_cfg) in &policy.servers {
                    let mut client =
                        DownstreamClient::connect_from_config(server_name, server_cfg).await?;
                    for tool in client.tools() {
                        let schema = ToolSchema {
                            server: server_name.clone(),
                            name: tool.name.clone(),
                            description: tool.description.clone(),
                            input_schema: tool.input_schema.clone(),
                        };
                        store.verify_or_record(&schema, PinMode::Tofu)?;
                        count += 1;
                    }
                    client.shutdown().await;
                }

                store.save(&pins)?;
                println!("Updated {count} tool pins in '{}'.", pins.display());
            }
        },
        Commands::Init {
            config,
            out,
            pins,
            audit_log,
            workspace,
            dry_run,
        } => {
            let opts = init::InitOptions {
                config: config.clone(),
                out: out.clone(),
                pins,
                audit_log,
                workspace,
                dry_run,
                capring_bin: None,
            };
            let outcome = init::run_init(&opts)?;
            if !dry_run && !outcome.already_wrapped {
                println!(
                    "CapRing wrapped {} server(s) [{}] ({})",
                    outcome.wrapped_servers.len(),
                    outcome.wrapped_servers.join(", "),
                    outcome.client_format
                );
                if let Some(backup) = &outcome.backup_path {
                    println!("  Backup : {}", backup.display());
                }
                println!(
                    "  Policy : {} ({} bytes)",
                    out.display(),
                    outcome.toml_preview.len()
                );
                println!(
                    "  Config : {} ({} bytes)",
                    config.display(),
                    outcome.json_preview.len()
                );
            }
        }
        Commands::Replay {
            audit_log,
            rewind,
            workspace,
        } => {
            let outcome = replay::run_replay(&audit_log, rewind, &workspace)?;
            println!(
                "Replay complete: {} event(s), {} rendered bytes, rewound={}.",
                outcome.event_count,
                outcome.rendered.len(),
                outcome.rewound.is_some()
            );
        }
        Commands::Doctor {
            config,
            pins,
            client_config,
            skip_connect,
            json,
        } => {
            let report = doctor::run_doctor(&doctor::DoctorOptions {
                config,
                pins,
                client_config,
                skip_connect,
            })
            .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", report.render_text());
            }
            if !report.ok {
                bail!(
                    "capring doctor found {} critical issue(s)",
                    report.fail_count
                );
            }
        }
        Commands::Mock { .. } => unreachable!(),
    }

    Ok(())
}

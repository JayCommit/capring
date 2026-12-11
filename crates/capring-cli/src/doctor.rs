use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::Result;
use capring_core::{DiagnosticSeverity, PinError, PinMode, PinStore, PolicyConfig, ToolSchema};
use capring_mux::DownstreamClient;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Options controlling `capring doctor` diagnostics.
#[derive(Debug, Clone)]
pub struct DoctorOptions {
    pub config: PathBuf,
    pub pins: PathBuf,
    pub client_config: Option<PathBuf>,
    pub skip_connect: bool,
}

/// Outcome severity for a single `capring doctor` check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

/// Single diagnostic result reported by `capring doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub category: String,
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

/// Full report returned by [`run_doctor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub pass_count: usize,
    pub warn_count: usize,
    pub fail_count: usize,
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    fn from_checks(checks: Vec<DoctorCheck>) -> Self {
        let pass_count = checks
            .iter()
            .filter(|c| c.status == CheckStatus::Pass)
            .count();
        let warn_count = checks
            .iter()
            .filter(|c| c.status == CheckStatus::Warn)
            .count();
        let fail_count = checks
            .iter()
            .filter(|c| c.status == CheckStatus::Fail)
            .count();
        Self {
            ok: fail_count == 0,
            pass_count,
            warn_count,
            fail_count,
            checks,
        }
    }

    /// Formats a human-readable terminal diagnostic table.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str("========================================================================\n");
        out.push_str(&format!(
            "  CapRing Doctor v{} — Environment & Security Diagnostics\n",
            env!("CARGO_PKG_VERSION")
        ));
        out.push_str("========================================================================\n");
        for check in &self.checks {
            let tag = match check.status {
                CheckStatus::Pass => "[PASS]",
                CheckStatus::Warn => "[WARN]",
                CheckStatus::Fail => "[FAIL]",
            };
            out.push_str(&format!(
                "  {tag} {:<12} {:<28} {}\n",
                check.category, check.name, check.detail
            ));
        }
        out.push_str("------------------------------------------------------------------------\n");
        out.push_str(&format!(
            "  Result: {} ({} passed, {} warnings, {} failed)\n",
            if self.ok { "HEALTHY" } else { "ISSUES FOUND" },
            self.pass_count,
            self.warn_count,
            self.fail_count
        ));
        out.push_str("========================================================================\n");
        out
    }
}

/// Executes all `capring doctor` checks: policy syntax/lint, pin store, live downstream MCP
/// connectivity & BLAKE3 pin verification, and local MCP client config wrapping status.
pub async fn run_doctor(opts: &DoctorOptions) -> Result<DoctorReport> {
    let mut checks = Vec::new();

    // 1. Load & validate capring.toml policy.
    let policy = match PolicyConfig::from_file(&opts.config) {
        Ok(cfg) => {
            checks.push(DoctorCheck {
                category: "policy".to_string(),
                name: "parse_toml".to_string(),
                status: CheckStatus::Pass,
                detail: format!(
                    "loaded '{}' ({} servers, {} tool rules, {} explicit rules)",
                    opts.config.display(),
                    cfg.servers.len(),
                    cfg.tools.len(),
                    cfg.rules.len()
                ),
            });

            let diags = cfg.validate();
            if diags.is_empty() {
                checks.push(DoctorCheck {
                    category: "policy".to_string(),
                    name: "static_lint".to_string(),
                    status: CheckStatus::Pass,
                    detail: "all globs, server transports, and security defaults valid".to_string(),
                });
            } else {
                for d in diags {
                    checks.push(DoctorCheck {
                        category: "policy".to_string(),
                        name: d.code,
                        status: match d.severity {
                            DiagnosticSeverity::Error => CheckStatus::Fail,
                            DiagnosticSeverity::Warning => CheckStatus::Warn,
                        },
                        detail: d.message,
                    });
                }
            }
            Some(cfg)
        }
        Err(err) => {
            checks.push(DoctorCheck {
                category: "policy".to_string(),
                name: "parse_toml".to_string(),
                status: CheckStatus::Fail,
                detail: format!("failed to load '{}': {err}", opts.config.display()),
            });
            None
        }
    };

    // 2. Load BLAKE3 pin store.
    let pin_mode = policy.as_ref().map_or(PinMode::Tofu, |p| p.policy.pin_mode);
    let pin_store = match PinStore::load(&opts.pins) {
        Ok(store) => {
            if !opts.pins.exists() {
                let status = if pin_mode == PinMode::Enforce {
                    CheckStatus::Fail
                } else {
                    CheckStatus::Warn
                };
                checks.push(DoctorCheck {
                    category: "pins".to_string(),
                    name: "pin_store".to_string(),
                    status,
                    detail: format!(
                        "pin store '{}' does not exist yet (mode={pin_mode:?})",
                        opts.pins.display()
                    ),
                });
            } else {
                checks.push(DoctorCheck {
                    category: "pins".to_string(),
                    name: "pin_store".to_string(),
                    status: CheckStatus::Pass,
                    detail: format!(
                        "loaded '{}' ({} BLAKE3 tool pins, mode={pin_mode:?})",
                        opts.pins.display(),
                        store.pins().len()
                    ),
                });
            }
            Some(store)
        }
        Err(err) => {
            checks.push(DoctorCheck {
                category: "pins".to_string(),
                name: "pin_store".to_string(),
                status: CheckStatus::Fail,
                detail: format!("corrupt pin store '{}': {err}", opts.pins.display()),
            });
            None
        }
    };

    // 3. Test downstream MCP connectivity & live BLAKE3 schema pins.
    if let Some(cfg) = &policy {
        if opts.skip_connect {
            checks.push(DoctorCheck {
                category: "downstream".to_string(),
                name: "connectivity".to_string(),
                status: CheckStatus::Warn,
                detail: "skipped live downstream connectivity check (--skip-connect)".to_string(),
            });
        } else if cfg.servers.is_empty() {
            checks.push(DoctorCheck {
                category: "downstream".to_string(),
                name: "connectivity".to_string(),
                status: CheckStatus::Warn,
                detail: "no downstream MCP servers configured in [servers.*]".to_string(),
            });
        } else {
            for (server_name, server_cfg) in &cfg.servers {
                let started = Instant::now();
                match DownstreamClient::connect_from_config(server_name, server_cfg).await {
                    Ok(mut client) => {
                        let elapsed_ms = started.elapsed().as_millis();
                        checks.push(DoctorCheck {
                            category: "downstream".to_string(),
                            name: format!("server:{server_name}"),
                            status: CheckStatus::Pass,
                            detail: format!(
                                "connected in {elapsed_ms}ms ({} tools, {} resources, {} prompts)",
                                client.tools().len(),
                                client.resources().len(),
                                client.prompts().len()
                            ),
                        });

                        if let Some(store) = &pin_store {
                            for tool in client.tools() {
                                let schema = ToolSchema {
                                    server: server_name.clone(),
                                    name: tool.name.clone(),
                                    description: tool.description.clone(),
                                    input_schema: tool.input_schema.clone(),
                                };
                                let namespaced = schema.namespaced_name();
                                match store.verify(&schema) {
                                    Ok(()) => {
                                        checks.push(DoctorCheck {
                                            category: "pins".to_string(),
                                            name: namespaced,
                                            status: CheckStatus::Pass,
                                            detail: "BLAKE3 schema pin matches".to_string(),
                                        });
                                    }
                                    Err(PinError::ToolPinViolation {
                                        expected, actual, ..
                                    }) if expected == "<unpinned>" => {
                                        let status = if pin_mode == PinMode::Enforce {
                                            CheckStatus::Fail
                                        } else {
                                            CheckStatus::Warn
                                        };
                                        checks.push(DoctorCheck {
                                            category: "pins".to_string(),
                                            name: namespaced,
                                            status,
                                            detail: format!(
                                                "unpinned (live={}); run `capring pins update`",
                                                actual.chars().take(12).collect::<String>()
                                            ),
                                        });
                                    }
                                    Err(err) => {
                                        checks.push(DoctorCheck {
                                            category: "pins".to_string(),
                                            name: namespaced,
                                            status: CheckStatus::Fail,
                                            detail: format!("PIN DRIFT / POSSIBLE RUG-PULL: {err}"),
                                        });
                                    }
                                }
                            }
                        }

                        client.shutdown().await;
                    }
                    Err(err) => {
                        checks.push(DoctorCheck {
                            category: "downstream".to_string(),
                            name: format!("server:{server_name}"),
                            status: CheckStatus::Fail,
                            detail: format!("failed to connect: {err}"),
                        });
                    }
                }
            }
        }
    }

    // 4. Inspect local MCP client config if provided.
    if let Some(client_path) = &opts.client_config {
        checks.push(inspect_client_config(client_path));
    } else {
        for candidate in discover_local_client_configs() {
            if candidate.exists() {
                checks.push(inspect_client_config(&candidate));
            }
        }
    }

    Ok(DoctorReport::from_checks(checks))
}

fn inspect_client_config(path: &Path) -> DoctorCheck {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("client_config")
        .to_string();

    let raw = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(err) => {
            return DoctorCheck {
                category: "client".to_string(),
                name,
                status: CheckStatus::Fail,
                detail: format!("failed to read '{}': {err}", path.display()),
            };
        }
    };

    let parsed: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(err) => {
            return DoctorCheck {
                category: "client".to_string(),
                name,
                status: CheckStatus::Fail,
                detail: format!("invalid JSON in '{}': {err}", path.display()),
            };
        }
    };

    let servers_map = parsed
        .get("mcpServers")
        .and_then(Value::as_object)
        .or_else(|| {
            parsed
                .get("mcp")
                .and_then(Value::as_object)
                .and_then(|m| m.get("servers"))
                .and_then(Value::as_object)
        })
        .or_else(|| parsed.get("servers").and_then(Value::as_object));

    let Some(map) = servers_map else {
        return DoctorCheck {
            category: "client".to_string(),
            name,
            status: CheckStatus::Warn,
            detail: format!("'{}' has no recognized MCP server map", path.display()),
        };
    };

    let wrapped = map.len() == 1
        && map
            .get("capring")
            .and_then(Value::as_object)
            .and_then(|c| c.get("args"))
            .and_then(Value::as_array)
            .is_some_and(|args| args.iter().any(|a| a.as_str() == Some("proxy")));

    if wrapped {
        DoctorCheck {
            category: "client".to_string(),
            name,
            status: CheckStatus::Pass,
            detail: format!("'{}' is wrapped by capring proxy", path.display()),
        }
    } else {
        DoctorCheck {
            category: "client".to_string(),
            name,
            status: CheckStatus::Warn,
            detail: format!(
                "'{}' exposes {} direct MCP server(s); run `capring init --config {}`",
                path.display(),
                map.len(),
                path.display()
            ),
        }
    }
}

fn discover_local_client_configs() -> Vec<PathBuf> {
    let mut paths = vec![
        PathBuf::from(".mcp.json"),
        PathBuf::from(".cursor/mcp.json"),
    ];
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let home_dir = PathBuf::from(home);
        paths.push(home_dir.join(".claude.json"));
        paths.push(home_dir.join(".cursor").join("mcp.json"));
        #[cfg(target_os = "macos")]
        paths.push(
            home_dir
                .join("Library")
                .join("Application Support")
                .join("Claude")
                .join("claude_desktop_config.json"),
        );
    }
    #[cfg(target_os = "windows")]
    if let Some(appdata) = std::env::var_os("APPDATA") {
        paths.push(
            PathBuf::from(appdata)
                .join("Claude")
                .join("claude_desktop_config.json"),
        );
    }
    paths
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn doctor_reports_healthy_for_valid_config_and_wrapped_client() {
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("capring.toml");
        std::fs::write(&cfg_path, include_str!("../../../examples/capring.toml")).unwrap();

        let client_cfg = dir.path().join("mcp.json");
        std::fs::write(
            &client_cfg,
            r#"{"mcpServers":{"capring":{"command":"capring","args":["proxy","--config","capring.toml"]}}}"#,
        )
        .unwrap();

        let report = run_doctor(&DoctorOptions {
            config: cfg_path,
            pins: dir.path().join("pins.json"),
            client_config: Some(client_cfg),
            skip_connect: true,
        })
        .await
        .unwrap();

        assert!(report.ok);
        assert_eq!(report.fail_count, 0);
        assert!(report
            .checks
            .iter()
            .any(|c| c.category == "client" && c.status == CheckStatus::Pass));
    }

    #[tokio::test]
    async fn doctor_flags_invalid_globs_and_unwrapped_client() {
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("bad.toml");
        std::fs::write(
            &cfg_path,
            r#"
[policy]
default_integrity = "trusted"

[servers.bad]
command = ""

[[tools]]
pattern = "[unclosed"
confidentiality = "internal"
integrity = "trusted"
sink_class = "read_only"
"#,
        )
        .unwrap();

        let client_cfg = dir.path().join("unwrapped.json");
        std::fs::write(
            &client_cfg,
            r#"{"mcpServers":{"fs":{"command":"npx","args":["-y","@mcp/fs"]}}}"#,
        )
        .unwrap();

        let report = run_doctor(&DoctorOptions {
            config: cfg_path,
            pins: dir.path().join("pins.json"),
            client_config: Some(client_cfg),
            skip_connect: true,
        })
        .await
        .unwrap();

        assert!(!report.ok);
        assert!(report.fail_count >= 2);
        assert!(report
            .checks
            .iter()
            .any(|c| c.name == "server_missing_transport" && c.status == CheckStatus::Fail));
        assert!(report
            .checks
            .iter()
            .any(|c| c.name == "invalid_tool_glob" && c.status == CheckStatus::Fail));
        assert!(report
            .checks
            .iter()
            .any(|c| c.category == "client" && c.status == CheckStatus::Warn));
    }
}

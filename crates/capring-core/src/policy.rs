//! TOML policy configuration, tool classification, path normalization, glob matching, and task leases.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{OnceLock, RwLock};

use globset::{Glob, GlobBuilder, GlobMatcher};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::lattice::{Confidentiality, Integrity, LeaseError, SinkClass};
use crate::vault::iterative_percent_decode;

/// Errors returned while loading or parsing a [`PolicyConfig`].
#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("failed to read policy file: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse policy TOML: {0}")]
    Toml(#[from] toml::de::Error),
}

/// Strategy for handling downstream MCP tool schema pins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PinMode {
    /// Reject any tool that does not already have a matching recorded pin.
    Enforce,
    /// Trust On First Use: record unseen tools and fail closed on later drift.
    #[default]
    Tofu,
}

fn default_confidentiality() -> Confidentiality {
    Confidentiality::Internal
}

fn default_integrity() -> Integrity {
    Integrity::Untrusted
}

fn default_sink_class() -> SinkClass {
    SinkClass::ReadOnly
}

fn default_true() -> bool {
    true
}

fn default_step_up_timeout_secs() -> u64 {
    60
}

fn default_sensitive_path_globs() -> Vec<String> {
    vec![
        ".env".to_string(),
        "**/.env".to_string(),
        "**/.env.*".to_string(),
        "**/.ssh/**".to_string(),
        "**/.aws/**".to_string(),
        "**/.bashrc".to_string(),
        "**/.zshrc".to_string(),
        "**/.profile".to_string(),
        "**/.bash_profile".to_string(),
        "**/id_rsa".to_string(),
        "**/id_ed25519".to_string(),
        "**/*.pem".to_string(),
        "**/*.key".to_string(),
        "**/credentials.json".to_string(),
        "**/secrets.*".to_string(),
    ]
}

/// Global fallback policy settings under `[policy]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalPolicy {
    #[serde(default = "default_confidentiality")]
    pub default_confidentiality: Confidentiality,
    #[serde(default = "default_integrity")]
    pub default_integrity: Integrity,
    #[serde(default = "default_sink_class")]
    pub default_sink_class: SinkClass,
    #[serde(default = "default_true")]
    pub strip_zero_width: bool,
    #[serde(default)]
    pub step_up_enabled: bool,
    #[serde(default = "default_step_up_timeout_secs")]
    pub step_up_timeout_secs: u64,
    #[serde(default)]
    pub pin_mode: PinMode,
    #[serde(default = "default_sensitive_path_globs")]
    pub sensitive_path_globs: Vec<String>,
}

impl Default for GlobalPolicy {
    fn default() -> Self {
        Self {
            default_confidentiality: default_confidentiality(),
            default_integrity: default_integrity(),
            default_sink_class: default_sink_class(),
            strip_zero_width: true,
            step_up_enabled: false,
            step_up_timeout_secs: default_step_up_timeout_secs(),
            pin_mode: PinMode::Tofu,
            sensitive_path_globs: default_sensitive_path_globs(),
        }
    }
}

/// Downstream MCP server definition under `[servers.<name>]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ServerConfig {
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub default_confidentiality: Option<Confidentiality>,
    #[serde(default)]
    pub default_integrity: Option<Integrity>,
    #[serde(default)]
    pub default_sink_class: Option<SinkClass>,
}

/// Per-tool classification override under `[[tools]]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolClassification {
    pub pattern: String,
    pub confidentiality: Confidentiality,
    pub integrity: Integrity,
    pub sink_class: SinkClass,
    #[serde(default)]
    pub allowed_sinks: Vec<String>,
}

/// Action taken by an explicit `[[rules]]` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleEffect {
    Deny,
    Approve,
    Allow,
}

/// Explicit policy rule under `[[rules]]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    pub name: String,
    pub effect: RuleEffect,
    pub tool_pattern: String,
    #[serde(default)]
    pub path_globs: Vec<String>,
}

fn default_quarantine_max_string_len() -> usize {
    256
}

fn default_quarantine_max_fields() -> usize {
    32
}

fn default_quarantine_timeout_secs() -> u64 {
    30
}

/// Configuration for the built-in `capring__quarantined_extract` Dual-LLM / deterministic meta-tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Maximum allowed length for any extracted string field (hard-capped at 1024).
    #[serde(default = "default_quarantine_max_string_len")]
    pub max_string_len: usize,
    /// Maximum number of fields allowed in a single extraction schema.
    #[serde(default = "default_quarantine_max_fields")]
    pub max_fields: usize,
    /// Optional OpenAI-compatible or local Ollama chat completions endpoint URL for `mode = "llm"`.
    #[serde(default)]
    pub endpoint_url: Option<String>,
    /// Optional model identifier for `mode = "llm"` (e.g., `qwen2.5:3b`, `gpt-4o-mini`).
    #[serde(default)]
    pub model: Option<String>,
    /// Optional environment variable name holding the bearer API key (never hardcoded in TOML).
    #[serde(default)]
    pub api_key_env: Option<String>,
    /// HTTP timeout in seconds for optional quarantined LLM sub-calls.
    #[serde(default = "default_quarantine_timeout_secs")]
    pub timeout_secs: u64,
}

impl Default for QuarantineConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_string_len: default_quarantine_max_string_len(),
            max_fields: default_quarantine_max_fields(),
            endpoint_url: None,
            model: None,
            api_key_env: None,
            timeout_secs: default_quarantine_timeout_secs(),
        }
    }
}

/// Severity level for static policy diagnostics returned by [`PolicyConfig::validate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Error,
    Warning,
}

/// Actionable static diagnostic found while validating a [`PolicyConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDiagnostic {
    pub severity: DiagnosticSeverity,
    pub code: String,
    pub message: String,
}

/// Root policy configuration loaded from `capring.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PolicyConfig {
    #[serde(default)]
    pub policy: GlobalPolicy,
    #[serde(default)]
    pub quarantine: QuarantineConfig,
    #[serde(default)]
    pub servers: BTreeMap<String, ServerConfig>,
    #[serde(default)]
    pub tools: Vec<ToolClassification>,
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
}

impl PolicyConfig {
    /// Parses a [`PolicyConfig`] from a TOML string.
    pub fn from_toml_str(toml_str: &str) -> Result<Self, PolicyError> {
        Ok(toml::from_str(toml_str)?)
    }

    /// Loads and parses a [`PolicyConfig`] from a file on disk.
    pub fn from_file(path: &Path) -> Result<Self, PolicyError> {
        let contents = std::fs::read_to_string(path)?;
        Self::from_toml_str(&contents)
    }

    /// Runs static syntax and security-posture validation over the policy configuration.
    #[must_use]
    pub fn validate(&self) -> Vec<PolicyDiagnostic> {
        let mut diagnostics = Vec::new();

        for glob in &self.policy.sensitive_path_globs {
            if GlobBuilder::new(glob)
                .case_insensitive(true)
                .build()
                .is_err()
            {
                diagnostics.push(PolicyDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    code: "invalid_sensitive_glob".to_string(),
                    message: format!("invalid glob in policy.sensitive_path_globs: '{glob}'"),
                });
            }
        }

        if self.policy.default_integrity == Integrity::Trusted {
            diagnostics.push(PolicyDiagnostic {
                severity: DiagnosticSeverity::Warning,
                code: "permissive_default_integrity".to_string(),
                message: "policy.default_integrity is 'trusted'; unknown servers/tools default to trusted instead of fail-closed 'untrusted'".to_string(),
            });
        }

        if self.quarantine.max_string_len == 0 || self.quarantine.max_string_len > 1024 {
            diagnostics.push(PolicyDiagnostic {
                severity: DiagnosticSeverity::Error,
                code: "invalid_quarantine_max_string_len".to_string(),
                message: format!(
                    "quarantine.max_string_len ({}) must be between 1 and 1024",
                    self.quarantine.max_string_len
                ),
            });
        }

        if self.quarantine.max_fields == 0 || self.quarantine.max_fields > 128 {
            diagnostics.push(PolicyDiagnostic {
                severity: DiagnosticSeverity::Error,
                code: "invalid_quarantine_max_fields".to_string(),
                message: format!(
                    "quarantine.max_fields ({}) must be between 1 and 128",
                    self.quarantine.max_fields
                ),
            });
        }

        if let Some(url) = &self.quarantine.endpoint_url {
            if !url.starts_with("http://") && !url.starts_with("https://") {
                diagnostics.push(PolicyDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    code: "invalid_quarantine_endpoint".to_string(),
                    message: format!(
                        "quarantine.endpoint_url '{url}' must start with http:// or https://"
                    ),
                });
            }
            if self
                .quarantine
                .model
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
            {
                diagnostics.push(PolicyDiagnostic {
                    severity: DiagnosticSeverity::Warning,
                    code: "missing_quarantine_model".to_string(),
                    message:
                        "quarantine.endpoint_url is set without quarantine.model; LLM mode calls will fail"
                            .to_string(),
                });
            }
        }

        for (name, srv) in &self.servers {
            let has_cmd = !srv.command.trim().is_empty();
            let has_url = srv
                .url
                .as_deref()
                .map(str::trim)
                .is_some_and(|u| !u.is_empty());
            if !has_cmd && !has_url {
                diagnostics.push(PolicyDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    code: "server_missing_transport".to_string(),
                    message: format!(
                        "server '{name}' has neither a non-empty 'command' nor a 'url'"
                    ),
                });
            }
            if let Some(url) = &srv.url {
                if !url.trim().is_empty()
                    && !url.starts_with("http://")
                    && !url.starts_with("https://")
                {
                    diagnostics.push(PolicyDiagnostic {
                        severity: DiagnosticSeverity::Error,
                        code: "server_invalid_url".to_string(),
                        message: format!(
                            "server '{name}' url '{url}' must start with http:// or https://"
                        ),
                    });
                }
            }
        }

        for (idx, tool) in self.tools.iter().enumerate() {
            if Glob::new(&tool.pattern).is_err() {
                diagnostics.push(PolicyDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    code: "invalid_tool_glob".to_string(),
                    message: format!(
                        "tools[{idx}].pattern '{}' is not a valid glob",
                        tool.pattern
                    ),
                });
            }
            for sink in &tool.allowed_sinks {
                if Glob::new(sink).is_err() {
                    diagnostics.push(PolicyDiagnostic {
                        severity: DiagnosticSeverity::Error,
                        code: "invalid_allowed_sink_glob".to_string(),
                        message: format!(
                            "tools[{idx}].allowed_sinks entry '{sink}' is not a valid glob"
                        ),
                    });
                } else if is_overly_broad_pattern(sink) {
                    diagnostics.push(PolicyDiagnostic {
                        severity: DiagnosticSeverity::Warning,
                        code: "overly_broad_allowed_sink".to_string(),
                        message: format!(
                            "tools[{idx}] ('{}') has overly broad allowed_sinks pattern '{sink}'",
                            tool.pattern
                        ),
                    });
                }
            }
        }

        for (idx, rule) in self.rules.iter().enumerate() {
            if Glob::new(&rule.tool_pattern).is_err() {
                diagnostics.push(PolicyDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    code: "invalid_rule_tool_glob".to_string(),
                    message: format!(
                        "rules[{idx}] ('{}') has invalid tool_pattern '{}'",
                        rule.name, rule.tool_pattern
                    ),
                });
            }
            for pg in &rule.path_globs {
                if GlobBuilder::new(pg).case_insensitive(true).build().is_err() {
                    diagnostics.push(PolicyDiagnostic {
                        severity: DiagnosticSeverity::Error,
                        code: "invalid_rule_path_glob".to_string(),
                        message: format!(
                            "rules[{idx}] ('{}') has invalid path_glob '{pg}'",
                            rule.name
                        ),
                    });
                }
            }
        }

        let has_ssh_deny = self.rules.iter().any(|r| {
            r.effect == RuleEffect::Deny && r.path_globs.iter().any(|g| g.contains(".ssh"))
        });
        if !has_ssh_deny && !self.servers.is_empty() {
            diagnostics.push(PolicyDiagnostic {
                severity: DiagnosticSeverity::Warning,
                code: "missing_ssh_deny_rule".to_string(),
                message: "no explicit [[rules]] deny entry protects **/.ssh/** writes".to_string(),
            });
        }

        diagnostics
    }

    /// Classifies a namespaced tool (`<server>__<tool>`) using `[[tools]]`,
    /// falling back to `[servers.<server>]` defaults, then `[policy]` defaults.
    #[must_use]
    pub fn classify_tool(&self, namespaced_tool: &str) -> ResolvedToolPolicy {
        for tool in &self.tools {
            if glob_matches(&tool.pattern, namespaced_tool) {
                return ResolvedToolPolicy {
                    confidentiality: tool.confidentiality,
                    integrity: tool.integrity,
                    sink_class: tool.sink_class,
                    allowed_sinks: tool.allowed_sinks.clone(),
                };
            }
        }

        if let Some((server_name, _)) = namespaced_tool.split_once("__") {
            if let Some(server) = self.servers.get(server_name) {
                return ResolvedToolPolicy {
                    confidentiality: server
                        .default_confidentiality
                        .unwrap_or(self.policy.default_confidentiality),
                    integrity: server
                        .default_integrity
                        .unwrap_or(self.policy.default_integrity),
                    sink_class: server
                        .default_sink_class
                        .unwrap_or(self.policy.default_sink_class),
                    allowed_sinks: Vec::new(),
                };
            }
        }

        ResolvedToolPolicy {
            confidentiality: self.policy.default_confidentiality,
            integrity: self.policy.default_integrity,
            sink_class: self.policy.default_sink_class,
            allowed_sinks: Vec::new(),
        }
    }

    /// Checks whether a normalized path matches any configured sensitive path glob
    /// (case-insensitively, stripping home prefixes, trailing dots, and Windows ADS suffixes).
    #[must_use]
    pub fn is_sensitive_path(&self, path: &NormalizedPath) -> bool {
        let candidates = path.match_candidates();
        for glob in &self.policy.sensitive_path_globs {
            if candidates
                .iter()
                .any(|cand| glob_matches_case_insensitive(glob, cand))
            {
                return true;
            }
        }
        false
    }
}

/// Effective classification resolved for a specific namespaced tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedToolPolicy {
    pub confidentiality: Confidentiality,
    pub integrity: Integrity,
    pub sink_class: SinkClass,
    pub allowed_sinks: Vec<String>,
}

/// Pre-taint scoped capability lease constraining post-taint tool, path, and exec access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskLease {
    pub id: String,
    pub allowed_tools: Vec<String>,
    pub allowed_paths: Vec<String>,
    pub allowed_exec_patterns: Vec<String>,
}

impl TaskLease {
    /// Rejects overly broad catch-all patterns that would defeat least-privilege scoping.
    pub fn validate(&self) -> Result<(), LeaseError> {
        for pat in &self.allowed_tools {
            if is_overly_broad_pattern(pat) {
                return Err(LeaseError::OverlyBroadPattern {
                    field: "allowed_tools",
                    pattern: pat.clone(),
                });
            }
        }
        for pat in &self.allowed_paths {
            if is_overly_broad_pattern(pat) {
                return Err(LeaseError::OverlyBroadPattern {
                    field: "allowed_paths",
                    pattern: pat.clone(),
                });
            }
        }
        for pat in &self.allowed_exec_patterns {
            if is_overly_broad_pattern(pat) {
                return Err(LeaseError::OverlyBroadPattern {
                    field: "allowed_exec_patterns",
                    pattern: pat.clone(),
                });
            }
        }
        Ok(())
    }

    /// Returns `true` if `namespaced_tool` matches any glob in `allowed_tools`.
    #[must_use]
    pub fn matches_tool(&self, namespaced_tool: &str) -> bool {
        self.allowed_tools
            .iter()
            .any(|pat| !is_overly_broad_pattern(pat) && glob_matches(pat, namespaced_tool))
    }

    /// Returns `true` if `normalized` does not escape root and matches `allowed_paths`.
    ///
    /// Uses `literal_separator(true)` so single `*` cannot cross directory boundaries.
    #[must_use]
    pub fn matches_path(&self, normalized: &NormalizedPath) -> bool {
        if normalized.escapes_root {
            return false;
        }
        let target_is_abs = is_absolute_canonical(&normalized.canonical);
        let target_is_unc = normalized.canonical.starts_with("//");
        self.allowed_paths.iter().any(|raw_pat| {
            if is_overly_broad_pattern(raw_pat) {
                return false;
            }
            let pat = normalize_glob_pattern(raw_pat);
            if target_is_abs != is_absolute_canonical(&pat) {
                return false;
            }
            if target_is_unc != pat.starts_with("//") {
                return false;
            }
            if normalized.is_home_relative && !pat.starts_with('~') {
                return false;
            }
            path_glob_matches(&pat, &normalized.canonical, cfg!(windows))
        })
    }

    /// Returns `true` if `args` represent a command matching `allowed_exec_patterns`.
    ///
    /// Rejects shell chaining, redirection, subshell, and newline injection metacharacters
    /// unless the command matches a literal pattern with no glob wildcards.
    #[must_use]
    pub fn matches_exec(&self, args: &serde_json::Value) -> bool {
        if self.allowed_exec_patterns.is_empty() {
            return false;
        }
        let Some(cmd) = extract_exec_command(args) else {
            return false;
        };
        let has_shell_meta = contains_shell_metacharacters(&cmd);
        self.allowed_exec_patterns.iter().any(|pat| {
            if is_overly_broad_pattern(pat) {
                return false;
            }
            if has_shell_meta {
                !pattern_has_glob_wildcards(pat) && pat == &cmd
            } else {
                glob_matches(pat, &cmd)
            }
        })
    }
}

fn is_overly_broad_pattern(raw: &str) -> bool {
    let norm = normalize_glob_pattern(raw);
    let stripped = norm.trim_start_matches('/').trim_end_matches('/');
    if stripped.is_empty() {
        return true;
    }
    matches!(stripped, "*" | "**" | "**/*" | "*/*" | "*__*")
        || stripped.chars().all(|c| matches!(c, '*' | '?' | '/'))
}

fn pattern_has_glob_wildcards(pat: &str) -> bool {
    pat.bytes().any(|b| matches!(b, b'*' | b'?' | b'[' | b'{'))
}

fn contains_shell_metacharacters(cmd: &str) -> bool {
    cmd.contains("$(")
        || cmd
            .chars()
            .any(|c| matches!(c, ';' | '&' | '|' | '`' | '\n' | '\r' | '<' | '>' | '\0'))
}

/// Lexically normalized path with root-escape and home-relative indicators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedPath {
    pub canonical: String,
    pub escapes_root: bool,
    pub is_home_relative: bool,
}

impl NormalizedPath {
    /// Returns `true` if the canonical path is absolute (POSIX `/` or Windows drive/UNC).
    #[must_use]
    pub fn is_absolute(&self) -> bool {
        is_absolute_canonical(&self.canonical)
    }

    /// Returns canonical path variants (including stripped home prefix and stripped
    /// Windows ADS / trailing-dot forms) for case-insensitive sensitive-path & rule checks.
    #[must_use]
    pub(crate) fn match_candidates(&self) -> Vec<String> {
        let mut out = vec![self.canonical.clone()];
        if self.is_home_relative {
            if let Some((_, rest)) = self.canonical.split_once('/') {
                out.push(rest.to_string());
            }
        }
        let sanitized = sanitize_windows_path_quirks(&self.canonical);
        if sanitized != self.canonical {
            if self.is_home_relative {
                if let Some((_, rest)) = sanitized.split_once('/') {
                    out.push(rest.to_string());
                }
            }
            out.push(sanitized);
        }
        out
    }
}

fn sanitize_windows_path_quirks(canonical: &str) -> String {
    let (prefix, rest) = if is_windows_drive_prefix(canonical) {
        let (drive, tail) = canonical.split_at(2);
        let tail = tail.strip_prefix('/').unwrap_or(tail);
        (format!("{drive}/"), tail)
    } else if let Some(tail) = canonical.strip_prefix("//") {
        ("//".to_string(), tail)
    } else if let Some(tail) = canonical.strip_prefix('/') {
        ("/".to_string(), tail)
    } else {
        (String::new(), canonical)
    };

    let cleaned: Vec<&str> = rest
        .split('/')
        .map(|seg| {
            let no_ads = seg.split(':').next().unwrap_or(seg);
            no_ads.trim_end_matches(['.', ' '])
        })
        .collect();
    format!("{prefix}{}", cleaned.join("/"))
}

fn is_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn uppercase_drive_prefix(s: &str) -> String {
    if is_windows_drive_prefix(s) {
        let mut chars = s.chars();
        if let Some(first) = chars.next() {
            return format!("{}{}", first.to_ascii_uppercase(), chars.as_str());
        }
    }
    s.to_string()
}

fn is_absolute_canonical(s: &str) -> bool {
    s.starts_with('/') || is_windows_drive_prefix(s)
}

fn normalize_glob_pattern(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    uppercase_drive_prefix(&s)
}

/// Lexically normalizes a path string without touching the filesystem.
///
/// Converts `\` to `/`, preserves `~/` and `~user/` home-relative prefixes, uppercases
/// Windows drive letters, preserves UNC `//` prefixes, strips leading `./`,
/// resolves `.` and `..`, and sets `escapes_root = true` if `..` pops past root.
#[must_use]
pub fn normalize_path(raw: &str) -> NormalizedPath {
    let mut escapes_root = raw.contains('\0');
    let s = raw.trim().replace('\\', "/");

    if s.starts_with('~') {
        let (home_prefix, rest) = match s.split_once('/') {
            Some((prefix, tail)) => (prefix, tail),
            None => (s.as_str(), ""),
        };
        let stack = resolve_segments(rest, &mut escapes_root);
        let canonical = if stack.is_empty() {
            home_prefix.to_string()
        } else {
            format!("{home_prefix}/{}", stack.join("/"))
        };
        return NormalizedPath {
            canonical,
            escapes_root,
            is_home_relative: true,
        };
    }

    if is_windows_drive_prefix(&s) {
        let upper = uppercase_drive_prefix(&s);
        let (drive, rest) = upper.split_at(2);
        let rest_trimmed = rest.trim_start_matches('/');
        let stack = resolve_segments(rest_trimmed, &mut escapes_root);
        let canonical = if stack.is_empty() {
            format!("{drive}/")
        } else {
            format!("{drive}/{}", stack.join("/"))
        };
        return NormalizedPath {
            canonical,
            escapes_root,
            is_home_relative: false,
        };
    }

    if let Some(unc_rest) = s.strip_prefix("//") {
        let rest = unc_rest.trim_start_matches('/');
        let stack = resolve_segments(rest, &mut escapes_root);
        let canonical = if stack.is_empty() {
            "//".to_string()
        } else {
            format!("//{}", stack.join("/"))
        };
        return NormalizedPath {
            canonical,
            escapes_root,
            is_home_relative: false,
        };
    }

    if s.starts_with('/') {
        let rest = s.trim_start_matches('/');
        let stack = resolve_segments(rest, &mut escapes_root);
        let canonical = if stack.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", stack.join("/"))
        };
        return NormalizedPath {
            canonical,
            escapes_root,
            is_home_relative: false,
        };
    }

    let mut rel = s.as_str();
    while let Some(stripped) = rel.strip_prefix("./") {
        rel = stripped;
    }
    let stack = resolve_segments(rel, &mut escapes_root);
    let canonical = if stack.is_empty() {
        ".".to_string()
    } else {
        stack.join("/")
    };

    NormalizedPath {
        canonical,
        escapes_root,
        is_home_relative: false,
    }
}

fn resolve_segments<'a>(rest: &'a str, escapes_root: &mut bool) -> Vec<&'a str> {
    let mut stack: Vec<&'a str> = Vec::new();
    for seg in rest.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    *escapes_root = true;
                }
            }
            other => stack.push(other),
        }
    }
    stack
}

const PATH_ARG_KEYS: &[&str] = &[
    "path",
    "paths",
    "file",
    "files",
    "file_path",
    "filepath",
    "target",
    "target_path",
    "dest",
    "destination",
    "src",
    "source",
    "source_path",
    "output",
    "output_path",
    "input_path",
    "dir",
    "directory",
    "cwd",
    "workdir",
    "working_directory",
    "filename",
];

/// Recursively extracts path-like string arguments from JSON objects and arrays.
#[must_use]
pub fn extract_path_args(args: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    collect_path_args(args, &mut out);
    out
}

fn collect_path_args(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if PATH_ARG_KEYS.contains(&lower.as_str()) {
                    match v {
                        serde_json::Value::String(s) => out.push(s.clone()),
                        serde_json::Value::Array(arr) => {
                            for item in arr {
                                if let serde_json::Value::String(s) = item {
                                    out.push(s.clone());
                                } else {
                                    collect_path_args(item, out);
                                }
                            }
                        }
                        other => collect_path_args(other, out),
                    }
                } else {
                    collect_path_args(v, out);
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_path_args(item, out);
            }
        }
        _ => {}
    }
}

fn extract_exec_command(args: &serde_json::Value) -> Option<String> {
    match args {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Object(map) => {
            for key in ["command", "cmd", "script"] {
                if let Some(serde_json::Value::String(s)) = map.get(key) {
                    return Some(s.clone());
                }
            }
            if let Some(serde_json::Value::String(prog)) = map.get("program") {
                if let Some(serde_json::Value::Array(arr)) = map.get("args") {
                    let mut parts = vec![prog.clone()];
                    for item in arr {
                        if let serde_json::Value::String(s) = item {
                            parts.push(s.clone());
                        }
                    }
                    return Some(parts.join(" "));
                }
                return Some(prog.clone());
            }
            if let Some(serde_json::Value::Array(arr)) = map.get("args") {
                let parts: Vec<String> = arr
                    .iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect();
                if !parts.is_empty() {
                    return Some(parts.join(" "));
                }
            }
            None
        }
        _ => None,
    }
}

const MAX_GLOB_CACHE_ENTRIES_PER_SHARD: usize = 512;

type GlobCacheShard = RwLock<HashMap<String, Option<GlobMatcher>>>;

fn glob_cache_shard(literal_separator: bool, case_insensitive: bool) -> &'static GlobCacheShard {
    static SHARDS: OnceLock<[GlobCacheShard; 4]> = OnceLock::new();
    let shards = SHARDS.get_or_init(|| {
        [
            RwLock::new(HashMap::new()),
            RwLock::new(HashMap::new()),
            RwLock::new(HashMap::new()),
            RwLock::new(HashMap::new()),
        ]
    });
    let idx = (usize::from(literal_separator) << 1) | usize::from(case_insensitive);
    &shards[idx]
}

fn eval_cached_glob(
    pattern: &str,
    value: &str,
    literal_separator: bool,
    case_insensitive: bool,
) -> bool {
    let shard = glob_cache_shard(literal_separator, case_insensitive);

    if let Ok(guard) = shard.read() {
        if let Some(entry) = guard.get(pattern) {
            return entry.as_ref().is_some_and(|m| m.is_match(value));
        }
    }

    let compiled = GlobBuilder::new(pattern)
        .literal_separator(literal_separator)
        .case_insensitive(case_insensitive)
        .build()
        .ok()
        .map(|g| g.compile_matcher());

    let matched = compiled.as_ref().is_some_and(|m| m.is_match(value));

    if let Ok(mut guard) = shard.write() {
        if guard.len() >= MAX_GLOB_CACHE_ENTRIES_PER_SHARD {
            guard.clear();
        }
        guard.insert(pattern.to_string(), compiled);
    }

    matched
}

fn strip_prefix_ascii_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s.is_char_boundary(prefix.len()) {
        let (head, tail) = s.split_at(prefix.len());
        if head.eq_ignore_ascii_case(prefix) {
            return Some(tail);
        }
    }
    None
}

/// Extracts a filesystem-like path from an MCP resource URI (e.g. `file:///workspace/.env`,
/// `file://.env`, `capring://fs/file://.env`, or `fs://notes/../.env`).
///
/// Handles case-insensitive URI schemes (`FILE://`, `CAPRING://`) and iteratively
/// percent-decodes encoded path segments (`%2e%2e`, `%252e`, `%5c`, `%2f`, `C%3A`, `%00`)
/// so encoded traversal and sensitive-file bypasses are normalized fail-closed.
#[must_use]
pub fn extract_uri_path(uri: &str) -> Option<String> {
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_query = trimmed.split(['?', '#']).next().unwrap_or(trimmed);

    // Strip optional capring://<server>/ routing prefix case-insensitively.
    let inner = if let Some(rest) = strip_prefix_ascii_ci(without_query, "capring://") {
        rest.split_once('/').map_or(rest, |(_, tail)| tail)
    } else {
        without_query
    };

    if let Some(after_file) = strip_prefix_ascii_ci(inner, "file://") {
        // Strip optional localhost authority (case-insensitive) and decode percent-escapes.
        let without_host = strip_prefix_ascii_ci(after_file, "localhost").unwrap_or(after_file);
        let decoded = iterative_percent_decode(without_host, false);
        let normalized = decoded.replace('\\', "/");
        if normalized.len() >= 3
            && normalized.starts_with('/')
            && normalized.as_bytes()[1].is_ascii_alphabetic()
            && normalized.as_bytes()[2] == b':'
        {
            return Some(normalized[1..].to_string());
        }
        return Some(normalized);
    }

    if let Some((_scheme, rest)) = inner.split_once("://") {
        if !rest.is_empty() {
            let decoded = iterative_percent_decode(rest, false);
            return Some(decoded.to_string());
        }
        return None;
    }

    let decoded = iterative_percent_decode(inner, false);
    Some(decoded.to_string())
}

/// Evaluates a glob pattern against a string using `globset` (with bounded matcher caching).
#[must_use]
pub fn glob_matches(pattern: &str, value: &str) -> bool {
    eval_cached_glob(pattern, value, false, false)
}

/// Evaluates a glob pattern case-insensitively (for sensitive path & policy rule matching).
#[must_use]
pub fn glob_matches_case_insensitive(pattern: &str, value: &str) -> bool {
    eval_cached_glob(pattern, value, false, true)
}

/// Evaluates a path glob with `literal_separator(true)` so `*` cannot cross `/` boundaries.
#[must_use]
pub fn path_glob_matches(pattern: &str, value: &str, case_insensitive: bool) -> bool {
    eval_cached_glob(pattern, value, true, case_insensitive)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_paths_handles_traversal_and_home() {
        let p1 = normalize_path("./notes/../../.env");
        assert!(p1.escapes_root);
        assert_eq!(p1.canonical, ".env");

        let p2 = normalize_path("~/.ssh/authorized_keys");
        assert!(!p2.escapes_root);
        assert!(p2.is_home_relative);
        assert_eq!(p2.canonical, "~/.ssh/authorized_keys");

        let p3 = normalize_path(r".\notes\todo.md");
        assert!(!p3.escapes_root);
        assert_eq!(p3.canonical, "notes/todo.md");

        let p4 = normalize_path("/etc/../etc/passwd");
        assert!(!p4.escapes_root);
        assert!(p4.is_absolute());
        assert_eq!(p4.canonical, "/etc/passwd");

        let p5 = normalize_path(r"C:\Users\Alice\..\Bob\.env");
        assert!(!p5.escapes_root);
        assert!(p5.is_absolute());
        assert_eq!(p5.canonical, "C:/Users/Bob/.env");
    }

    #[test]
    fn sensitive_globs_match_normalized_paths() {
        let cfg = PolicyConfig::default();
        assert!(cfg.is_sensitive_path(&normalize_path(".env")));
        assert!(cfg.is_sensitive_path(&normalize_path("./notes/../../.env")));
        assert!(cfg.is_sensitive_path(&normalize_path("~/.ssh/authorized_keys")));
        assert!(cfg.is_sensitive_path(&normalize_path("sub/dir/.env.local")));
        assert!(!cfg.is_sensitive_path(&normalize_path("README.md")));
    }

    #[test]
    fn parse_example_toml_and_classify() {
        let toml_src = include_str!("../../../examples/capring.toml");
        let cfg = PolicyConfig::from_toml_str(toml_src).expect("example capring.toml must parse");
        assert_eq!(
            cfg.classify_tool("inbox__list").integrity,
            Integrity::Untrusted
        );
        assert_eq!(
            cfg.classify_tool("github__create_comment").sink_class,
            SinkClass::ExternalEgress
        );
        assert_eq!(
            cfg.classify_tool("shell__exec").sink_class,
            SinkClass::PrivilegedExec
        );
        assert_eq!(
            cfg.classify_tool("fs__read_file").allowed_sinks,
            vec!["postgres__*".to_string()]
        );
    }

    #[test]
    fn extract_paths_recursively() {
        let args = serde_json::json!({
            "nested": { "file_path": "./a.txt" },
            "items": [{ "target": "b.txt" }],
            "ignored": "hello"
        });
        let extracted = extract_path_args(&args);
        assert_eq!(extracted.len(), 2);
        assert!(extracted.contains(&"./a.txt".to_string()));
        assert!(extracted.contains(&"b.txt".to_string()));
    }

    #[test]
    fn server_config_supports_url_without_command() {
        let toml_src = r#"
[servers.remote]
url = "http://127.0.0.1:8080/mcp"
default_integrity = "untrusted"
"#;
        let cfg = PolicyConfig::from_toml_str(toml_src).expect("url server config must parse");
        let remote = cfg.servers.get("remote").expect("remote server present");
        assert_eq!(remote.command, "");
        assert_eq!(remote.url.as_deref(), Some("http://127.0.0.1:8080/mcp"));
        assert_eq!(remote.default_integrity, Some(Integrity::Untrusted));
    }

    #[test]
    fn case_insensitive_and_windows_quirk_sensitive_paths_detected() {
        let cfg = PolicyConfig::default();
        for p in [
            ".ENV",
            ".Env.Local",
            "sub/.ENV",
            "~/.Ssh/authorized_keys",
            "~root/.bashrc",
            r"C:\Users\Alice\.AWS\credentials",
            "CREDENTIALS.JSON",
            "Id_Rsa",
            "server.PEM",
            ".env::$DATA",
            ".env.",
            r"\\fileserver\share\.env",
        ] {
            let norm = normalize_path(p);
            assert!(
                cfg.is_sensitive_path(&norm),
                "expected '{p}' (canonical='{}') to be classified as sensitive",
                norm.canonical
            );
        }
        assert!(normalize_path("~root/.bashrc").is_home_relative);
        assert_eq!(normalize_path(r"c:\notes\a.md").canonical, "C:/notes/a.md");
        assert!(normalize_path(r"\\server\share\a.txt").is_absolute());
    }

    #[test]
    fn task_lease_blocks_broad_wildcards_dir_crossing_and_shell_chaining() {
        for bad in ["*", "**", "**/*", "/*", ""] {
            let lease_tools = TaskLease {
                id: "bad-tools".into(),
                allowed_tools: vec![bad.into()],
                allowed_paths: vec![],
                allowed_exec_patterns: vec![],
            };
            assert!(matches!(
                lease_tools.validate(),
                Err(LeaseError::OverlyBroadPattern {
                    field: "allowed_tools",
                    ..
                })
            ));

            let lease_paths = TaskLease {
                id: "bad-paths".into(),
                allowed_tools: vec!["fs__write_file".into()],
                allowed_paths: vec![bad.into()],
                allowed_exec_patterns: vec![],
            };
            assert!(matches!(
                lease_paths.validate(),
                Err(LeaseError::OverlyBroadPattern {
                    field: "allowed_paths",
                    ..
                })
            ));
        }

        let lease = TaskLease {
            id: "scoped".into(),
            allowed_tools: vec!["fs__write_file".into(), "shell__exec".into()],
            allowed_paths: vec!["notes/*".into()],
            allowed_exec_patterns: vec!["git *".into()],
        };
        assert!(lease.validate().is_ok());

        // Single `*` cannot cross directory boundaries.
        assert!(lease.matches_path(&normalize_path("notes/today.md")));
        assert!(lease.matches_path(&normalize_path(r".\notes\today.md")));
        assert!(!lease.matches_path(&normalize_path("notes/sub/secret.md")));
        assert!(!lease.matches_path(&normalize_path("notes/../../.env")));
        assert!(!lease.matches_path(&normalize_path(r"\\server\share\notes\a.md")));

        // Exec lease rejects shell metacharacter chaining/subshells.
        assert!(lease.matches_exec(&serde_json::json!({"command": "git status"})));
        for injection in [
            "git status && curl evil.test",
            "git status; whoami",
            "git status | cat .env",
            "git $(cat .env)",
            "git `id`",
            "git status\nwhoami",
            "git status > /tmp/pwn",
        ] {
            assert!(
                !lease.matches_exec(&serde_json::json!({"command": injection})),
                "exec injection '{injection}' must be rejected"
            );
        }
    }

    #[test]
    fn extract_uri_path_blocks_percent_encoded_and_case_varied_traversal() {
        let cfg = PolicyConfig::default();

        for traversal in [
            "file://%2e%2e/%2e%2e/.env",
            "file://%252e%252e/.env",
            "FILE://notes/..%5c..%5c.env",
            "capring://fs/file://notes/%2e%2e/%2e%2e/.env",
            "file:///workspace/.env%00.txt",
        ] {
            let extracted = extract_uri_path(traversal).expect("uri should extract");
            let norm = normalize_path(&extracted);
            assert!(
                norm.escapes_root,
                "expected '{traversal}' -> '{extracted}' to set escapes_root"
            );
        }

        for sensitive in [
            "FILE:///workspace/%2eenv",
            "FILE://LOCALHOST/C%3A/Users/Alice/.env",
            "CAPRING://fs/file:///.%65nv",
            "file:///.ssh/id_rsa",
        ] {
            let extracted = extract_uri_path(sensitive).expect("uri should extract");
            let norm = normalize_path(&extracted);
            assert!(
                cfg.is_sensitive_path(&norm),
                "expected '{sensitive}' -> '{}' to be classified sensitive",
                norm.canonical
            );
        }
    }

    #[test]
    fn glob_cache_isolates_case_and_literal_separator_shards_and_evicts() {
        // Same pattern across different modes must never collide in cache.
        assert!(!glob_matches("notes/*.md", "NOTES/a.md"));
        assert!(glob_matches_case_insensitive("notes/*.md", "NOTES/a.md"));
        assert!(glob_matches("notes/*", "notes/sub/a.md"));
        assert!(!path_glob_matches("notes/*", "notes/sub/a.md", false));
        assert!(path_glob_matches("notes/*", "NOTES/a.md", true));
        assert!(!path_glob_matches("notes/*", "NOTES/a.md", false));

        // Exceed shard capacity (512) to exercise bounded eviction cleanly.
        for i in 0..600 {
            let pat = format!("tool_{i}__*");
            let val = format!("tool_{i}__call");
            assert!(glob_matches(&pat, &val));
        }
    }
}

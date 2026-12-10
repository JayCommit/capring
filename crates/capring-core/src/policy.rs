//! TOML policy configuration, tool classification, path normalization, glob matching, and task leases.

use std::collections::BTreeMap;
use std::path::Path;

use globset::{Glob, GlobBuilder};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::lattice::{Confidentiality, Integrity, LeaseError, SinkClass};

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

/// Root policy configuration loaded from `capring.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PolicyConfig {
    #[serde(default)]
    pub policy: GlobalPolicy,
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
    let s = raw.trim().replace('\\', "/");
    let mut escapes_root = false;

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

/// Evaluates a glob pattern against a string using `globset`.
#[must_use]
pub fn glob_matches(pattern: &str, value: &str) -> bool {
    let Ok(glob) = Glob::new(pattern) else {
        return false;
    };
    glob.compile_matcher().is_match(value)
}

/// Evaluates a glob pattern case-insensitively (for sensitive path & policy rule matching).
#[must_use]
pub fn glob_matches_case_insensitive(pattern: &str, value: &str) -> bool {
    let Ok(glob) = GlobBuilder::new(pattern).case_insensitive(true).build() else {
        return false;
    };
    glob.compile_matcher().is_match(value)
}

/// Evaluates a path glob with `literal_separator(true)` so `*` cannot cross `/` boundaries.
#[must_use]
pub fn path_glob_matches(pattern: &str, value: &str, case_insensitive: bool) -> bool {
    let Ok(glob) = GlobBuilder::new(pattern)
        .literal_separator(true)
        .case_insensitive(case_insensitive)
        .build()
    else {
        return false;
    };
    glob.compile_matcher().is_match(value)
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
}

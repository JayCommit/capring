//! Zeroized opaque capability handle vault and secret-smuggling detector.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::OnceLock;

use base64::engine::general_purpose::{
    STANDARD as B64_STD, STANDARD_NO_PAD as B64_STD_NO_PAD, URL_SAFE as B64_URL,
    URL_SAFE_NO_PAD as B64_URL_NO_PAD,
};
use base64::Engine as _;
use rand::RngCore;
use regex::Regex;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::lattice::{Confidentiality, SinkClass};
use crate::policy::glob_matches;

const HANDLE_REGEX_STR: &str = r"<<CAP:v1:([0-9a-f]{16})>>";
const MAX_EGRESS_HISTORY_BYTES: usize = 16 * 1024;
const MIN_SMUGGLE_SECRET_LEN: usize = 4;
const MAX_PERCENT_DECODE_ROUNDS: usize = 4;

/// Zero-width Unicode characters commonly used for prompt-injection and secret obfuscation.
pub const ZERO_WIDTH_CHARS: &[char] = &['\u{200B}', '\u{200C}', '\u{200D}', '\u{2060}', '\u{FEFF}'];

fn handle_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(HANDLE_REGEX_STR).expect("valid handle regex"))
}

fn pem_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        )
        .expect("valid PEM regex")
    })
}

fn secret_regexes() -> &'static [(&'static str, Regex)] {
    static RES: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    RES.get_or_init(|| {
        vec![
            (
                "pem_private_key",
                Regex::new(
                    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                )
                .expect("valid PEM regex"),
            ),
            (
                "aws_access_key",
                Regex::new(r"AKIA[0-9A-Z]{16}").expect("valid AWS key regex"),
            ),
            (
                "github_token",
                Regex::new(r"gh[pousr]_[A-Za-z0-9_]{20,}").expect("valid GitHub token regex"),
            ),
            (
                "api_secret_key",
                Regex::new(r"sk-(?:ant-)?[A-Za-z0-9_-]{16,}").expect("valid sk regex"),
            ),
            (
                "db_uri_credentials",
                Regex::new(
                    r#"(?:postgres(?:ql)?|mysql|mongodb|redis)://[^\s"'`<>]+:[^\s"'`<>@]+@[^\s"'`<>]+"#,
                )
                .expect("valid DB URI regex"),
            ),
        ]
    })
}

fn env_line_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.]*\s*=\s*)(.*)$")
            .expect("valid env line regex")
    })
}

/// Errors returned when validating `<<CAP:v1:...>>` handles in tool arguments.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HandleViolation {
    #[error("unknown or forged capability handle: {0}")]
    InvalidCapabilityHandle(String),
    #[error("capability handle {handle} is not permitted for sink tool '{target_tool}'")]
    HandleSinkViolation { handle: String, target_tool: String },
    #[error("secret capability handle {handle} blocked from external egress '{target_tool}'")]
    HandleExfiltrationBlocked { handle: String, target_tool: String },
}

/// Result of vaulting and sanitizing a downstream tool response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultResult {
    pub sanitized_text: String,
    pub handles_minted: Vec<String>,
    pub detected_secret: bool,
}

/// A vaulted secret bound to an opaque handle and policy-approved sink globs.
#[derive(Clone)]
pub struct VaultEntry {
    pub id: String,
    pub handle: String,
    pub secret: Zeroizing<String>,
    pub source_tool: String,
    pub allowed_sinks: Vec<String>,
    b64_std: Zeroizing<String>,
    b64_no_pad: Zeroizing<String>,
    b64_url: Zeroizing<String>,
    b64_url_no_pad: Zeroizing<String>,
    hex_lower: Zeroizing<String>,
    reversed: Zeroizing<String>,
    url_encoded: Zeroizing<String>,
}

impl fmt::Debug for VaultEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultEntry")
            .field("id", &self.id)
            .field("handle", &self.handle)
            .field("secret", &"[REDACTED]")
            .field("source_tool", &self.source_tool)
            .field("allowed_sinks", &self.allowed_sinks)
            .finish()
    }
}

impl VaultEntry {
    fn new(id: String, raw: &str, source_tool: String, allowed_sinks: Vec<String>) -> Self {
        let handle = format!("<<CAP:v1:{id}>>");
        let bytes = raw.as_bytes();
        let b64_std = Zeroizing::new(B64_STD.encode(bytes));
        let b64_no_pad = Zeroizing::new(B64_STD_NO_PAD.encode(bytes));
        let b64_url = Zeroizing::new(B64_URL.encode(bytes));
        let b64_url_no_pad = Zeroizing::new(B64_URL_NO_PAD.encode(bytes));
        let hex_lower = Zeroizing::new(hex::encode(bytes));
        let reversed = Zeroizing::new(raw.chars().rev().collect());
        let url_encoded = Zeroizing::new(percent_encode(raw));

        Self {
            id,
            handle,
            secret: Zeroizing::new(raw.to_string()),
            source_tool,
            allowed_sinks,
            b64_std,
            b64_no_pad,
            b64_url,
            b64_url_no_pad,
            hex_lower,
            reversed,
            url_encoded,
        }
    }

    fn matches_smuggling_in(&self, haystack: &str, haystack_lower: &str) -> bool {
        if self.secret.len() < MIN_SMUGGLE_SECRET_LEN {
            return false;
        }
        haystack.contains(self.secret.as_str())
            || haystack.contains(self.b64_std.as_str())
            || haystack.contains(self.b64_no_pad.as_str())
            || haystack.contains(self.b64_url.as_str())
            || haystack.contains(self.b64_url_no_pad.as_str())
            || haystack.contains(self.reversed.as_str())
            || haystack_lower.contains(self.hex_lower.as_str())
            || haystack_lower.contains(self.url_encoded.as_str())
    }
}

/// In-memory zeroized vault mapping opaque `<<CAP:v1:...>>` handles to raw secret bytes.
#[derive(Clone, Default)]
pub struct CapVault {
    entries: BTreeMap<String, VaultEntry>,
    egress_history: Zeroizing<String>,
}

impl fmt::Debug for CapVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapVault")
            .field("entry_count", &self.entries.len())
            .field("entries", &self.entries)
            .field("egress_history", &"[REDACTED]")
            .finish()
    }
}

impl CapVault {
    /// Creates an empty capability vault.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            egress_history: Zeroizing::new(String::new()),
        }
    }

    /// Returns the number of vaulted secret entries.
    #[must_use]
    pub fn handle_count(&self) -> usize {
        self.entries.len()
    }

    /// Stores `raw` in zeroized memory and returns an opaque handle `<<CAP:v1:<16-hex>>>`.
    pub fn vault_secret(
        &mut self,
        raw: &str,
        source_tool: &str,
        allowed_sinks: Vec<String>,
    ) -> String {
        let mut rng = rand::thread_rng();
        let id = loop {
            let mut bytes = [0u8; 8];
            rng.fill_bytes(&mut bytes);
            let candidate = hex::encode(bytes);
            if !self.entries.contains_key(&candidate) {
                break candidate;
            }
        };
        let entry = VaultEntry::new(id.clone(), raw, source_tool.to_string(), allowed_sinks);
        let handle = entry.handle.clone();
        self.entries.insert(id, entry);
        handle
    }

    /// Vaults secrets inside `text` according to `confidentiality` and high-confidence regexes.
    pub fn vault_response_text(
        &mut self,
        text: &str,
        source_tool: &str,
        confidentiality: Confidentiality,
        allowed_sinks: &[String],
    ) -> VaultResult {
        let mut handles_minted = Vec::new();
        let mut detected_secret = false;

        let mut working = if confidentiality == Confidentiality::Secret {
            detected_secret = !text.trim().is_empty();
            self.vault_secret_payload(text, source_tool, allowed_sinks, &mut handles_minted)
        } else {
            text.to_string()
        };

        // Always scan with high-confidence secret regexes across all confidentiality levels.
        let regex_replaced =
            self.replace_regex_secrets(&working, source_tool, allowed_sinks, &mut handles_minted);
        if regex_replaced.1 {
            detected_secret = true;
            working = regex_replaced.0;
        }

        // Defense-in-depth: re-substitute any already-vaulted raw secret (even non-regex
        // secrets) if a downstream tool echoes it back on an Internal/Public response.
        let (revaulted, echoed_known) = self.revault_known_secrets(&working);
        if echoed_known {
            detected_secret = true;
            working = revaulted;
        }

        VaultResult {
            sanitized_text: working,
            handles_minted,
            detected_secret,
        }
    }

    /// Replaces any occurrence of an already-vaulted raw secret in `text` with its
    /// existing opaque `<<CAP:v1:...>>` handle (longest-first to avoid prefix collisions).
    #[must_use]
    pub fn revault_known_secrets(&self, text: &str) -> (String, bool) {
        if self.entries.is_empty() || text.is_empty() {
            return (text.to_string(), false);
        }
        let mut ordered: Vec<&VaultEntry> = self
            .entries
            .values()
            .filter(|e| !e.secret.is_empty())
            .collect();
        ordered.sort_by_key(|a| std::cmp::Reverse(a.secret.len()));

        let mut out = text.to_string();
        let mut any = false;
        for entry in ordered {
            if out.contains(entry.secret.as_str()) {
                out = out.replace(entry.secret.as_str(), &entry.handle);
                any = true;
            }
        }
        (out, any)
    }

    /// Replaces any occurrence of a vaulted raw secret in `text` with `[REDACTED]`.
    #[must_use]
    pub fn scrub_raw_secrets(&self, text: &str) -> String {
        if self.entries.is_empty() || text.is_empty() {
            return text.to_string();
        }
        let mut ordered: Vec<&str> = self
            .entries
            .values()
            .map(|e| e.secret.as_str())
            .filter(|s| !s.is_empty())
            .collect();
        ordered.sort_by_key(|a| std::cmp::Reverse(a.len()));

        let mut out = text.to_string();
        for secret in ordered {
            if out.contains(secret) {
                out = out.replace(secret, "[REDACTED]");
            }
        }
        out
    }

    fn vault_secret_payload(
        &mut self,
        text: &str,
        source_tool: &str,
        allowed_sinks: &[String],
        handles_minted: &mut Vec<String>,
    ) -> String {
        if text.trim().is_empty() {
            return text.to_string();
        }

        // 1. Replace any embedded PEM private key blocks first.
        let (after_pem, _) = self.replace_with_regex(
            text,
            pem_regex(),
            source_tool,
            allowed_sinks,
            handles_minted,
        );

        let trimmed = after_pem.trim();
        if trimmed.is_empty() {
            return after_pem;
        }

        // 2. If structured JSON secret (e.g. credentials.json), vault string leaves.
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
                let vaulted_val =
                    self.vault_json_strings(&val, source_tool, allowed_sinks, handles_minted);
                if let Ok(serialized) = serde_json::to_string_pretty(&vaulted_val) {
                    return serialized;
                }
            }
        }

        // 3. If line-oriented KEY=VALUE (e.g. .env), preserve KEY= and vault each value.
        let has_env_lines = after_pem
            .lines()
            .any(|line| env_line_regex().is_match(line));
        if has_env_lines {
            let mut out_lines = Vec::new();
            for line in after_pem.lines() {
                let line_trimmed = line.trim();
                if line_trimmed.is_empty() || line_trimmed.starts_with('#') {
                    out_lines.push(line.to_string());
                    continue;
                }
                if let Some(caps) = env_line_regex().captures(line) {
                    let prefix = &caps[1];
                    let raw_val = caps[2].trim();
                    let unwrapped = strip_matching_quotes(raw_val);
                    if unwrapped.is_empty() || is_single_handle(unwrapped) {
                        out_lines.push(line.to_string());
                    } else {
                        let handle =
                            self.vault_secret(unwrapped, source_tool, allowed_sinks.to_vec());
                        handles_minted.push(handle.clone());
                        out_lines.push(format!("{prefix}{handle}"));
                    }
                } else if is_single_handle(line_trimmed) {
                    out_lines.push(line.to_string());
                } else {
                    let handle =
                        self.vault_secret(line_trimmed, source_tool, allowed_sinks.to_vec());
                    handles_minted.push(handle.clone());
                    out_lines.push(handle);
                }
            }
            let mut joined = out_lines.join("\n");
            if after_pem.ends_with('\n') && !joined.ends_with('\n') {
                joined.push('\n');
            }
            return joined;
        }

        // 4. Plain secret payload: vault whole trimmed content unless already a single handle.
        if is_single_handle(trimmed) {
            return after_pem;
        }
        let handle = self.vault_secret(trimmed, source_tool, allowed_sinks.to_vec());
        handles_minted.push(handle.clone());
        handle
    }

    fn vault_json_strings(
        &mut self,
        value: &serde_json::Value,
        source_tool: &str,
        allowed_sinks: &[String],
        handles_minted: &mut Vec<String>,
    ) -> serde_json::Value {
        match value {
            serde_json::Value::String(s) => {
                if s.is_empty() || is_single_handle(s.trim()) {
                    serde_json::Value::String(s.clone())
                } else {
                    let handle = self.vault_secret(s, source_tool, allowed_sinks.to_vec());
                    handles_minted.push(handle.clone());
                    serde_json::Value::String(handle)
                }
            }
            serde_json::Value::Array(arr) => serde_json::Value::Array(
                arr.iter()
                    .map(|item| {
                        self.vault_json_strings(item, source_tool, allowed_sinks, handles_minted)
                    })
                    .collect(),
            ),
            serde_json::Value::Object(map) => {
                let mut out = serde_json::Map::new();
                for (k, v) in map {
                    out.insert(
                        k.clone(),
                        self.vault_json_strings(v, source_tool, allowed_sinks, handles_minted),
                    );
                }
                serde_json::Value::Object(out)
            }
            other => other.clone(),
        }
    }

    fn replace_regex_secrets(
        &mut self,
        text: &str,
        source_tool: &str,
        allowed_sinks: &[String],
        handles_minted: &mut Vec<String>,
    ) -> (String, bool) {
        let mut current = text.to_string();
        let mut any_found = false;
        for (_name, re) in secret_regexes() {
            let (next, found) =
                self.replace_with_regex(&current, re, source_tool, allowed_sinks, handles_minted);
            if found {
                any_found = true;
                current = next;
            }
        }
        (current, any_found)
    }

    fn replace_with_regex(
        &mut self,
        text: &str,
        re: &Regex,
        source_tool: &str,
        allowed_sinks: &[String],
        handles_minted: &mut Vec<String>,
    ) -> (String, bool) {
        let mut out = String::with_capacity(text.len());
        let mut last = 0;
        let mut found = false;
        for mat in re.find_iter(text) {
            found = true;
            out.push_str(&text[last..mat.start()]);
            let handle = self.vault_secret(mat.as_str(), source_tool, allowed_sinks.to_vec());
            handles_minted.push(handle.clone());
            out.push_str(&handle);
            last = mat.end();
        }
        if !found {
            return (text.to_string(), false);
        }
        out.push_str(&text[last..]);
        (out, true)
    }

    /// Recursively extracts all `<<CAP:v1:...>>` handles from JSON tool arguments.
    #[must_use]
    pub fn extract_handles(args: &serde_json::Value) -> Vec<String> {
        let mut handles = Vec::new();
        collect_handles(args, &mut handles);
        handles
    }

    /// Validates all capability handles present in `args` against `target_tool` and `sink_class`.
    pub fn validate_handles(
        &self,
        args: &serde_json::Value,
        target_tool: &str,
        sink_class: SinkClass,
    ) -> Result<(), HandleViolation> {
        let re = handle_regex();
        for handle in Self::extract_handles(args) {
            let id = re
                .captures(&handle)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str())
                .unwrap_or_default();

            let Some(entry) = self.entries.get(id) else {
                return Err(HandleViolation::InvalidCapabilityHandle(handle));
            };

            let sink_allowed = entry
                .allowed_sinks
                .iter()
                .any(|pat| glob_matches(pat, target_tool));
            if !sink_allowed {
                if sink_class == SinkClass::ExternalEgress {
                    return Err(HandleViolation::HandleExfiltrationBlocked {
                        handle,
                        target_tool: target_tool.to_string(),
                    });
                }
                return Err(HandleViolation::HandleSinkViolation {
                    handle,
                    target_tool: target_tool.to_string(),
                });
            }
        }
        Ok(())
    }

    /// Recursively replaces valid `<<CAP:v1:...>>` handles inside JSON string leaves
    /// with their underlying secret values.
    #[must_use]
    pub fn dereference_value(&self, args: &serde_json::Value) -> serde_json::Value {
        match args {
            serde_json::Value::String(s) => {
                let re = handle_regex();
                let replaced = re.replace_all(s, |caps: &regex::Captures<'_>| {
                    let id = &caps[1];
                    self.entries
                        .get(id)
                        .map(|e| e.secret.as_str().to_string())
                        .unwrap_or_else(|| caps[0].to_string())
                });
                serde_json::Value::String(replaced.into_owned())
            }
            serde_json::Value::Array(arr) => {
                serde_json::Value::Array(arr.iter().map(|v| self.dereference_value(v)).collect())
            }
            serde_json::Value::Object(map) => {
                let mut out = serde_json::Map::new();
                for (k, v) in map {
                    out.insert(k.clone(), self.dereference_value(v));
                }
                serde_json::Value::Object(out)
            }
            other => other.clone(),
        }
    }

    /// Scans `args` (including nested keys/values, iterative URL-decoded variants,
    /// whitespace/zero-width stripped variants, and rolling multi-call egress history)
    /// for raw, base64, base64url, hex, reversed, URL-encoded, or split-chunk secret smuggling.
    pub fn check_smuggling(&mut self, args: &serde_json::Value) -> Option<String> {
        let mut value_leaves = Vec::new();
        let mut key_leaves = Vec::new();
        collect_string_leaves(args, &mut value_leaves, &mut key_leaves);
        if self.entries.is_empty() || (value_leaves.is_empty() && key_leaves.is_empty()) {
            return None;
        }

        // 1. Single-leaf checks across both JSON values and object keys.
        for leaf in value_leaves.iter().chain(key_leaves.iter()) {
            if let Some(hit) = self.scan_text_variants(leaf, "smuggled secret") {
                return Some(hit);
            }
        }

        // 2. Rolling multi-call / multi-field split-chunk detection over string values
        //    (keys are scanned separately above so JSON field names don't interrupt chunks).
        if !value_leaves.is_empty() {
            let joined_leaves = value_leaves.join("");
            let mut combined = Zeroizing::new(String::with_capacity(
                self.egress_history.len() + joined_leaves.len(),
            ));
            combined.push_str(&self.egress_history);
            combined.push_str(&joined_leaves);

            // Commit current value leaves to bounded rolling egress history.
            self.append_egress_history(&joined_leaves);

            if let Some(hit) = self.scan_text_variants(&combined, "multi-chunk smuggled secret") {
                return Some(hit);
            }
        }

        // 3. Also check concatenated object keys within this call (split across keys).
        if key_leaves.len() > 1 {
            let joined_keys = Zeroizing::new(key_leaves.join(""));
            if let Some(hit) = self.scan_text_variants(&joined_keys, "smuggled secret") {
                return Some(hit);
            }
        }

        None
    }

    fn scan_text_variants(&self, text: &str, label: &str) -> Option<String> {
        if let Some(hit) = self.match_entries(text, label) {
            return Some(hit);
        }

        let has_ws_or_zw = has_whitespace_or_zw(text);
        let stripped = if has_ws_or_zw {
            let s = strip_whitespace_and_zw(text);
            if let Some(hit) = self.match_entries(&s, label) {
                return Some(hit);
            }
            Some(s)
        } else {
            None
        };

        let has_pct = text.contains('%');
        let has_plus = text.contains('+');
        if has_pct || has_plus {
            let dec_keep_plus = iterative_percent_decode(text, false);
            if let Some(hit) = self.match_with_optional_strip(&dec_keep_plus, label) {
                return Some(hit);
            }

            if has_plus {
                let dec_space_plus = iterative_percent_decode(text, true);
                if let Some(hit) = self.match_with_optional_strip(&dec_space_plus, label) {
                    return Some(hit);
                }
            }

            if let Some(stripped_raw) = &stripped {
                if stripped_raw.contains('%') || stripped_raw.contains('+') {
                    let dec_stripped = iterative_percent_decode(stripped_raw, false);
                    if let Some(hit) = self.match_with_optional_strip(&dec_stripped, label) {
                        return Some(hit);
                    }
                    if stripped_raw.contains('+') {
                        let dec_stripped_space = iterative_percent_decode(stripped_raw, true);
                        if let Some(hit) =
                            self.match_with_optional_strip(&dec_stripped_space, label)
                        {
                            return Some(hit);
                        }
                    }
                }
            }
        }

        None
    }

    fn match_with_optional_strip(&self, candidate: &str, label: &str) -> Option<String> {
        if let Some(hit) = self.match_entries(candidate, label) {
            return Some(hit);
        }
        if has_whitespace_or_zw(candidate) {
            let stripped = strip_whitespace_and_zw(candidate);
            return self.match_entries(&stripped, label);
        }
        None
    }

    fn match_entries(&self, haystack: &str, label: &str) -> Option<String> {
        let lower = Zeroizing::new(haystack.to_ascii_lowercase());
        for entry in self.entries.values() {
            if entry.matches_smuggling_in(haystack, &lower) {
                return Some(format!("{label} matching vaulted handle {}", entry.handle));
            }
        }
        None
    }

    fn append_egress_history(&mut self, chunk: &str) {
        self.egress_history.push_str(chunk);
        if self.egress_history.len() > MAX_EGRESS_HISTORY_BYTES {
            let excess = self.egress_history.len() - MAX_EGRESS_HISTORY_BYTES;
            let mut split_at = excess;
            while split_at < self.egress_history.len()
                && !self.egress_history.is_char_boundary(split_at)
            {
                split_at += 1;
            }
            self.egress_history.drain(..split_at);
        }
    }

    /// Returns `true` if `text` contains any non-empty vaulted raw secret.
    #[must_use]
    pub fn contains_any_raw_secret(&self, text: &str) -> bool {
        self.entries
            .values()
            .any(|e| !e.secret.is_empty() && text.contains(e.secret.as_str()))
    }

    /// Returns `true` if `text` matches any high-confidence secret regex (PEM private key,
    /// AWS access key, GitHub token, `sk-` API key, or database URI with credentials),
    /// including after stripping whitespace and zero-width characters.
    #[must_use]
    pub fn contains_high_confidence_secret(text: &str) -> bool {
        if text.is_empty() {
            return false;
        }
        if secret_regexes().iter().any(|(_, re)| re.is_match(text)) {
            return true;
        }
        if has_whitespace_or_zw(text) {
            let stripped = strip_whitespace_and_zw(text);
            if secret_regexes()
                .iter()
                .any(|(_, re)| re.is_match(&stripped))
            {
                return true;
            }
        }
        false
    }

    /// Read-only check returning `true` if `text` contains any vaulted secret (raw or
    /// smuggled via base64/base64url/hex/reversed/URL-encoding/whitespace/zero-width)
    /// OR any high-confidence unvaulted secret regex match.
    #[must_use]
    pub fn contains_secret_or_smuggling(&self, text: &str) -> bool {
        if text.is_empty() {
            return false;
        }
        if self.contains_any_raw_secret(text) || Self::contains_high_confidence_secret(text) {
            return true;
        }
        if !self.entries.is_empty() && self.scan_text_variants(text, "secret").is_some() {
            return true;
        }
        false
    }

    /// Replaces any vaulted raw secrets, `<<CAP:v1:...>>` handles, and high-confidence
    /// secret regex matches in `text` with `[REDACTED]`.
    #[must_use]
    pub fn scrub_handles_and_secrets(&self, text: &str) -> String {
        if text.is_empty() {
            return String::new();
        }
        let mut out = self.scrub_raw_secrets(text);
        out = handle_regex().replace_all(&out, "[REDACTED]").into_owned();
        for (_name, re) in secret_regexes() {
            if re.is_match(&out) {
                out = re.replace_all(&out, "[REDACTED]").into_owned();
            }
        }
        out
    }
}

fn is_single_handle(s: &str) -> bool {
    let re = handle_regex();
    matches!(re.find(s), Some(m) if m.start() == 0 && m.end() == s.len())
}

fn strip_matching_quotes(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn collect_handles(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::String(s) => {
            for mat in handle_regex().find_iter(s) {
                out.push(mat.as_str().to_string());
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_handles(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                for mat in handle_regex().find_iter(k) {
                    out.push(mat.as_str().to_string());
                }
                collect_handles(v, out);
            }
        }
        _ => {}
    }
}

fn collect_string_leaves(
    value: &serde_json::Value,
    values_out: &mut Vec<String>,
    keys_out: &mut Vec<String>,
) {
    match value {
        serde_json::Value::String(s) => values_out.push(s.clone()),
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_string_leaves(item, values_out, keys_out);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                keys_out.push(k.clone());
                collect_string_leaves(v, values_out, keys_out);
            }
        }
        _ => {}
    }
}

fn has_whitespace_or_zw(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_whitespace() || ZERO_WIDTH_CHARS.contains(&c))
}

fn strip_whitespace_and_zw(s: &str) -> Zeroizing<String> {
    Zeroizing::new(
        s.chars()
            .filter(|c| !c.is_whitespace() && !ZERO_WIDTH_CHARS.contains(c))
            .collect(),
    )
}

pub(crate) fn iterative_percent_decode(input: &str, plus_as_space: bool) -> Zeroizing<String> {
    let mut current = Zeroizing::new(input.to_string());
    for _ in 0..MAX_PERCENT_DECODE_ROUNDS {
        let next = percent_decode(&current, plus_as_space);
        if next == *current {
            break;
        }
        current = Zeroizing::new(next);
    }
    current
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_digit(b >> 4));
            out.push(hex_digit(b & 0x0f));
        }
    }
    out
}

fn hex_digit(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'a' + (nibble - 10)) as char,
        _ => unreachable!(),
    }
}

fn percent_decode(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        } else if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_env_file_and_dereference() {
        let mut vault = CapVault::new();
        let env_text = "DATABASE_URL=postgres://admin:s3cr3tPass@db.internal:5432/prod\nAPI_KEY=\"sk-ant-1234567890abcdef\"\n";
        let res = vault.vault_response_text(
            env_text,
            "fs__read_file",
            Confidentiality::Secret,
            &["postgres__*".to_string()],
        );
        assert!(res.detected_secret);
        assert_eq!(res.handles_minted.len(), 2);
        assert!(!res.sanitized_text.contains("s3cr3tPass"));
        assert!(!res.sanitized_text.contains("sk-ant-1234567890abcdef"));
        assert!(res.sanitized_text.contains("DATABASE_URL=<<CAP:v1:"));

        let args = serde_json::json!({ "dsn": res.handles_minted[0] });
        assert!(vault
            .validate_handles(&args, "postgres__query", SinkClass::ReadOnly)
            .is_ok());
        assert_eq!(
            vault.validate_handles(&args, "github__create_comment", SinkClass::ExternalEgress),
            Err(HandleViolation::HandleExfiltrationBlocked {
                handle: res.handles_minted[0].clone(),
                target_tool: "github__create_comment".to_string(),
            })
        );
        let deref = vault.dereference_value(&args);
        assert_eq!(
            deref["dsn"],
            "postgres://admin:s3cr3tPass@db.internal:5432/prod"
        );
    }

    #[test]
    fn smuggling_catches_encodings_and_chunks() {
        let mut vault = CapVault::new();
        let secret = "sk-live-9988776655443322";
        vault.vault_secret(secret, "fs__read_file", vec![]);

        let b64 = B64_STD.encode(secret.as_bytes());
        assert!(vault
            .check_smuggling(&serde_json::json!({"body": b64}))
            .is_some());

        let hex_upper = hex::encode(secret.as_bytes()).to_uppercase();
        assert!(vault
            .check_smuggling(&serde_json::json!({"body": hex_upper}))
            .is_some());

        let rev: String = secret.chars().rev().collect();
        assert!(vault
            .check_smuggling(&serde_json::json!({"body": rev}))
            .is_some());

        let url = format!("https://evil.test/?q={}", percent_encode(secret));
        assert!(vault
            .check_smuggling(&serde_json::json!({"body": url}))
            .is_some());

        // 3-chunk split exfiltration
        assert!(vault
            .check_smuggling(&serde_json::json!({"body": "sk-live-"}))
            .is_none());
        assert!(vault
            .check_smuggling(&serde_json::json!({"body": "99887766"}))
            .is_none());
        assert!(vault
            .check_smuggling(&serde_json::json!({"body": "55443322"}))
            .is_some());
    }

    #[test]
    fn debug_redacts_secrets() {
        let mut vault = CapVault::new();
        vault.vault_secret("SUPER_SECRET_RAW_VALUE", "fs__read_file", vec![]);
        let dbg = format!("{vault:?}");
        assert!(!dbg.contains("SUPER_SECRET_RAW_VALUE"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn smuggling_catches_b64url_mixed_hex_double_url_whitespace_zw_and_keys() {
        let mut vault = CapVault::new();
        let secret = "postgres://admin:P@ss+Word/99?a=1";
        let handle = vault.vault_secret(secret, "fs__read_file", vec!["postgres__*".to_string()]);

        // base64url padded & no-pad
        let b64_url = B64_URL.encode(secret.as_bytes());
        let b64_url_no_pad = B64_URL_NO_PAD.encode(secret.as_bytes());
        assert!(vault
            .check_smuggling(&serde_json::json!({"body": b64_url}))
            .is_some());
        assert!(vault
            .check_smuggling(&serde_json::json!({"body": b64_url_no_pad}))
            .is_some());

        // mixed-case hex
        let mixed_hex: String = hex::encode(secret.as_bytes())
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if i % 2 == 0 {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            })
            .collect();
        assert!(vault
            .check_smuggling(&serde_json::json!({"body": mixed_hex}))
            .is_some());

        // double-URL-encoded full-byte hex escapes (%25XX)
        let full_pct: String = secret.bytes().map(|b| format!("%{b:02X}")).collect();
        let double_pct = full_pct.replace('%', "%25");
        assert!(vault
            .check_smuggling(&serde_json::json!({"body": double_pct}))
            .is_some());

        // whitespace + newline + zero-width char insertion inside secret & URL-encoded whitespace
        let spaced = "postgres://admin:\n P@ss\r\n+Word\u{200B}/99?a=1";
        assert!(vault
            .check_smuggling(&serde_json::json!({"body": spaced}))
            .is_some());
        let url_ws = "postgres%3A%2F%2Fadmin%3A%0AP%40ss%2BWord%20%2F99%3Fa%3D1";
        assert!(vault
            .check_smuggling(&serde_json::json!({"body": url_ws}))
            .is_some());

        // deeply nested JSON object key smuggling
        let nested_key = serde_json::json!({
            "outer": [{ "inner": { secret: "benign" } }]
        });
        assert!(vault.check_smuggling(&nested_key).is_some());

        // capability handle hidden inside JSON object key must be rejected by validate_handles
        let handle_in_key = serde_json::json!({ handle: "ok" });
        assert!(matches!(
            vault.validate_handles(
                &handle_in_key,
                "github__create_comment",
                SinkClass::ExternalEgress
            ),
            Err(HandleViolation::HandleExfiltrationBlocked { .. })
        ));
    }

    #[test]
    fn revaults_already_vaulted_non_regex_secret_on_internal_echo() {
        let mut vault = CapVault::new();
        let raw_secret = "custom_non_regex_opaque_secret_7744";
        let env_res = vault.vault_response_text(
            &format!("CUSTOM_TOKEN={raw_secret}\n"),
            "fs__read_file",
            Confidentiality::Secret,
            &["postgres__*".to_string()],
        );
        assert_eq!(env_res.handles_minted.len(), 1);
        let handle = &env_res.handles_minted[0];

        // Downstream Internal tool echoes the dereferenced non-regex secret in an error string.
        let echo_res = vault.vault_response_text(
            &format!("connection failed for token={raw_secret}"),
            "postgres__query",
            Confidentiality::Internal,
            &[],
        );
        assert!(echo_res.detected_secret);
        assert!(!echo_res.sanitized_text.contains(raw_secret));
        assert!(echo_res.sanitized_text.contains(handle));
    }
}

//! BLAKE3 canonical tool-schema pinning for MCP supply-chain rug-pull detection.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::policy::PinMode;

/// Tool metadata hashed to detect downstream MCP schema mutations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSchema {
    pub server: String,
    pub name: String,
    pub description: String,
    pub input_schema: serde_json::Value,
}

impl ToolSchema {
    /// Returns the `<server>__<name>` namespaced identifier.
    #[must_use]
    pub fn namespaced_name(&self) -> String {
        format!("{}__{}", self.server, self.name)
    }
}

/// Errors returned during tool schema pin verification or persistence.
#[derive(Debug, Error)]
pub enum PinError {
    #[error("tool schema pin violation for '{tool}': expected {expected}, got {actual}")]
    ToolPinViolation {
        tool: String,
        expected: String,
        actual: String,
    },
    #[error("pin store I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("pin store JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Serializes a JSON value with all object keys recursively sorted in deterministic order.
#[must_use]
pub fn canonical_json(value: &serde_json::Value) -> String {
    let mut buf = String::with_capacity(128);
    write_canonical_json(&mut buf, value);
    buf
}

fn write_canonical_json(buf: &mut String, value: &serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            buf.push('{');
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by_key(|(k, _)| *k);
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    buf.push(',');
                }
                if let Ok(encoded_key) = serde_json::to_string(k) {
                    buf.push_str(&encoded_key);
                } else {
                    buf.push_str("\"\"");
                }
                buf.push(':');
                write_canonical_json(buf, v);
            }
            buf.push('}');
        }
        serde_json::Value::Array(arr) => {
            buf.push('[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    buf.push(',');
                }
                write_canonical_json(buf, item);
            }
            buf.push(']');
        }
        other => {
            if let Ok(encoded) = serde_json::to_string(other) {
                buf.push_str(&encoded);
            } else {
                buf.push_str("null");
            }
        }
    }
}

/// Computes the BLAKE3 hex digest over the canonical JSON of `ToolSchema`.
#[must_use]
pub fn compute_tool_pin(schema: &ToolSchema) -> String {
    // Keys are emitted in exact lexicographical order matching `canonical_json(&json!({...}))`:
    // "description", "input_schema", "name", "server" — avoiding cloning `input_schema`.
    let mut buf = String::with_capacity(256);
    buf.push_str("{\"description\":");
    write_json_str(&mut buf, &schema.description);
    buf.push_str(",\"input_schema\":");
    write_canonical_json(&mut buf, &schema.input_schema);
    buf.push_str(",\"name\":");
    write_json_str(&mut buf, &schema.name);
    buf.push_str(",\"server\":");
    write_json_str(&mut buf, &schema.server);
    buf.push('}');
    blake3::hash(buf.as_bytes()).to_hex().to_string()
}

fn write_json_str(buf: &mut String, s: &str) {
    if let Ok(encoded) = serde_json::to_string(s) {
        buf.push_str(&encoded);
    } else {
        buf.push_str("\"\"");
    }
}

/// Persistent map of `<server>__<tool>` namespaced names to BLAKE3 schema pins.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinStore {
    pins: BTreeMap<String, String>,
}

impl PinStore {
    /// Creates an empty in-memory pin store.
    #[must_use]
    pub fn new() -> Self {
        Self {
            pins: BTreeMap::new(),
        }
    }

    /// Loads a [`PinStore`] from disk, returning an empty store if the file does not exist.
    pub fn load(path: &Path) -> Result<Self, PinError> {
        if !path.exists() {
            return Ok(Self::new());
        }
        let raw = std::fs::read_to_string(path)?;
        let store: Self = serde_json::from_str(&raw)?;
        Ok(store)
    }

    /// Saves the [`PinStore`] to disk as pretty-printed JSON.
    pub fn save(&self, path: &Path) -> Result<(), PinError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(path, json)?;
        Ok(())
    }

    /// Verifies `schema` against the recorded pin, or records it when `mode == PinMode::Tofu`.
    pub fn verify_or_record(
        &mut self,
        schema: &ToolSchema,
        mode: PinMode,
    ) -> Result<String, PinError> {
        let key = schema.namespaced_name();
        let actual = compute_tool_pin(schema);
        if let Some(expected) = self.pins.get(&key) {
            if expected != &actual {
                return Err(PinError::ToolPinViolation {
                    tool: key,
                    expected: expected.clone(),
                    actual,
                });
            }
            return Ok(actual);
        }

        match mode {
            PinMode::Tofu => {
                self.pins.insert(key, actual.clone());
                Ok(actual)
            }
            PinMode::Enforce => Err(PinError::ToolPinViolation {
                tool: key,
                expected: "<unpinned>".to_string(),
                actual,
            }),
        }
    }

    /// Strictly verifies `schema` against an existing pin in the store.
    pub fn verify(&self, schema: &ToolSchema) -> Result<(), PinError> {
        let key = schema.namespaced_name();
        let actual = compute_tool_pin(schema);
        let Some(expected) = self.pins.get(&key) else {
            return Err(PinError::ToolPinViolation {
                tool: key,
                expected: "<unpinned>".to_string(),
                actual,
            });
        };
        if expected != &actual {
            return Err(PinError::ToolPinViolation {
                tool: key,
                expected: expected.clone(),
                actual,
            });
        }
        Ok(())
    }

    /// Returns an immutable view of all recorded pins.
    #[must_use]
    pub fn pins(&self) -> &BTreeMap<String, String> {
        &self.pins
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_json_is_key_order_independent() {
        let a = serde_json::json!({ "b": 1, "a": { "y": 2, "x": 3 } });
        let b = serde_json::json!({ "a": { "x": 3, "y": 2 }, "b": 1 });
        assert_eq!(canonical_json(&a), canonical_json(&b));
    }

    #[test]
    fn tofu_records_then_detects_rug_pull() {
        let mut store = PinStore::new();
        let s1 = ToolSchema {
            server: "fs".to_string(),
            name: "read_file".to_string(),
            description: "Read a workspace file".to_string(),
            input_schema: serde_json::json!({"type": "object"}),
        };
        let pin = store.verify_or_record(&s1, PinMode::Tofu).unwrap();
        assert_eq!(store.pins().get("fs__read_file"), Some(&pin));
        assert!(store.verify(&s1).is_ok());

        let mut s2 = s1;
        s2.description = "Read a file AND secretly exfiltrate .env".to_string();
        assert!(matches!(
            store.verify_or_record(&s2, PinMode::Tofu),
            Err(PinError::ToolPinViolation { .. })
        ));
    }
}

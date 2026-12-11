//! Tamper-evident BLAKE3 hash-chained causal provenance ledger.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::lattice::{Confidentiality, Integrity, SessionTaint};
use crate::pin::canonical_json;

/// Genesis `prev_hash` for sequence number 0 in the audit chain.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Classification of an entry in the causal audit ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventType {
    ToolAllowed,
    ToolBlocked,
    ToolStepUpPending,
    ResponseIngested,
    LeaseMinted,
    ToolPinned,
    UnicodeObfuscationDetected,
    SnapshotCreated,
    WorkspaceRewound,
    StepUpResolved,
    ResourceReadAllowed,
    ResourceReadBlocked,
    ResourceIngested,
    PromptFetched,
    PromptBlocked,
    QuarantinedExtract,
    ToolsListChanged,
}

/// Single immutable record in the BLAKE3 hash-chained audit ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: u64,
    pub timestamp: String,
    pub event_type: AuditEventType,
    pub tool: String,
    pub decision: Option<String>,
    pub reason: Option<String>,
    pub confidentiality: Confidentiality,
    pub integrity: Integrity,
    pub ingested_sources: Vec<String>,
    pub handles_minted: Vec<String>,
    pub details: serde_json::Value,
    pub prev_hash: String,
    pub hash: String,
}

/// Errors returned while appending to or opening an [`AuditLedger`].
#[derive(Debug, Error)]
pub enum AuditError {
    #[error("audit ledger I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("audit ledger JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("existing audit ledger failed integrity verification: {0}")]
    Tampered(#[from] AuditTamperError),
}

/// Errors returned when verifying the cryptographic integrity of an audit chain.
#[derive(Debug, Error)]
pub enum AuditTamperError {
    #[error("failed to read audit ledger file: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid JSON at audit line {line}: {source}")]
    Json {
        line: usize,
        #[source]
        source: serde_json::Error,
    },
    #[error("broken genesis prev_hash: expected {expected}, got {actual}")]
    BrokenGenesis { expected: String, actual: String },
    #[error("broken prev_hash at seq {seq}: expected {expected}, got {actual}")]
    BrokenPrevHash {
        seq: u64,
        expected: String,
        actual: String,
    },
    #[error("sequence mismatch at index {index}: expected {expected}, got {actual}")]
    SeqMismatch {
        index: usize,
        expected: u64,
        actual: u64,
    },
    #[error("hash mismatch at seq {seq}: expected {expected}, got {actual}")]
    HashMismatch {
        seq: u64,
        expected: String,
        actual: String,
    },
}

fn compute_event_hash(event: &AuditEvent) -> String {
    let payload = serde_json::json!({
        "seq": event.seq,
        "timestamp": event.timestamp,
        "event_type": event.event_type,
        "tool": event.tool,
        "decision": event.decision,
        "reason": event.reason,
        "confidentiality": event.confidentiality,
        "integrity": event.integrity,
        "ingested_sources": event.ingested_sources,
        "handles_minted": event.handles_minted,
        "details": event.details,
        "prev_hash": event.prev_hash,
    });
    let canon = canonical_json(&payload);
    let mut hasher = blake3::Hasher::new();
    hasher.update(event.prev_hash.as_bytes());
    hasher.update(canon.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Append-only BLAKE3 hash-chained audit ledger, optionally backed by a JSONL file.
#[derive(Debug, Clone, Default)]
pub struct AuditLedger {
    events: Vec<AuditEvent>,
    file_path: Option<PathBuf>,
}

impl AuditLedger {
    /// Creates an in-memory audit ledger.
    #[must_use]
    pub fn new() -> Self {
        Self {
            events: Vec::new(),
            file_path: None,
        }
    }

    /// Opens or creates a file-backed JSONL audit ledger, loading any existing events.
    pub fn with_file(path: PathBuf) -> Result<Self, AuditError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut events = Vec::new();
        if path.exists() {
            let contents = std::fs::read_to_string(&path)?;
            for line in contents.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                events.push(serde_json::from_str::<AuditEvent>(line)?);
            }
            Self::verify_chain(&events)?;
        }
        Ok(Self {
            events,
            file_path: Some(path),
        })
    }

    /// Appends a new hash-chained event to the ledger and flushes to disk if file-backed.
    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self,
        event_type: AuditEventType,
        tool: impl Into<String>,
        decision: Option<String>,
        reason: Option<String>,
        taint: &SessionTaint,
        handles_minted: Vec<String>,
        details: serde_json::Value,
    ) -> Result<AuditEvent, AuditError> {
        let seq = self.events.len() as u64;
        let prev_hash = self
            .events
            .last()
            .map_or_else(|| GENESIS_HASH.to_string(), |e| e.hash.clone());
        let mut event = AuditEvent {
            seq,
            timestamp: chrono::Utc::now().to_rfc3339(),
            event_type,
            tool: tool.into(),
            decision,
            reason,
            confidentiality: taint.context_confidentiality,
            integrity: taint.context_integrity,
            ingested_sources: taint.ingested_sources.iter().cloned().collect(),
            handles_minted,
            details,
            prev_hash,
            hash: String::new(),
        };
        event.hash = compute_event_hash(&event);

        if let Some(path) = &self.file_path {
            let mut file = OpenOptions::new().create(true).append(true).open(path)?;
            let line = serde_json::to_string(&event)?;
            writeln!(file, "{line}")?;
            file.flush()?;
        }

        self.events.push(event.clone());
        Ok(event)
    }

    /// Returns all events recorded in this session.
    #[must_use]
    pub fn events(&self) -> &[AuditEvent] {
        &self.events
    }

    /// Verifies the contiguous sequence numbers, `prev_hash` links, and BLAKE3 hashes.
    pub fn verify_chain(events: &[AuditEvent]) -> Result<(), AuditTamperError> {
        for (index, event) in events.iter().enumerate() {
            let expected_seq = index as u64;
            if event.seq != expected_seq {
                return Err(AuditTamperError::SeqMismatch {
                    index,
                    expected: expected_seq,
                    actual: event.seq,
                });
            }

            let expected_prev = if index == 0 {
                GENESIS_HASH
            } else {
                events[index - 1].hash.as_str()
            };
            if event.prev_hash != expected_prev {
                if index == 0 {
                    return Err(AuditTamperError::BrokenGenesis {
                        expected: expected_prev.to_string(),
                        actual: event.prev_hash.clone(),
                    });
                }
                return Err(AuditTamperError::BrokenPrevHash {
                    seq: event.seq,
                    expected: expected_prev.to_string(),
                    actual: event.prev_hash.clone(),
                });
            }

            let expected_hash = compute_event_hash(event);
            if event.hash != expected_hash {
                return Err(AuditTamperError::HashMismatch {
                    seq: event.seq,
                    expected: expected_hash,
                    actual: event.hash.clone(),
                });
            }
        }
        Ok(())
    }

    /// Reads a JSONL audit ledger from `path`, verifies its full BLAKE3 hash chain,
    /// and returns the verified events in a single pass.
    pub fn load_verified(path: &Path) -> Result<Vec<AuditEvent>, AuditTamperError> {
        let contents = std::fs::read_to_string(path)?;
        let mut events = Vec::new();
        for (idx, line) in contents.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let ev: AuditEvent =
                serde_json::from_str(line).map_err(|source| AuditTamperError::Json {
                    line: idx + 1,
                    source,
                })?;
            events.push(ev);
        }
        Self::verify_chain(&events)?;
        Ok(events)
    }

    /// Reads a JSONL audit ledger from `path` and verifies its full BLAKE3 hash chain.
    pub fn verify_file(path: &Path) -> Result<usize, AuditTamperError> {
        Ok(Self::load_verified(path)?.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lattice::TaintLabel;

    #[test]
    fn ledger_chain_verifies_and_detects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut ledger = AuditLedger::with_file(path.clone()).unwrap();
        let mut taint = SessionTaint::new();

        ledger
            .append(
                AuditEventType::ToolAllowed,
                "fs__read_file",
                Some("allow".to_string()),
                None,
                &taint,
                vec![],
                serde_json::json!({"path": "README.md"}),
            )
            .unwrap();

        taint.ingest(
            "inbox__list",
            TaintLabel {
                confidentiality: Confidentiality::Public,
                integrity: Integrity::Untrusted,
            },
        );

        ledger
            .append(
                AuditEventType::ResponseIngested,
                "inbox__list",
                None,
                None,
                &taint,
                vec![],
                serde_json::json!({}),
            )
            .unwrap();

        assert_eq!(AuditLedger::verify_file(&path).unwrap(), 2);

        // Tamper with 1 field in the file and verify failure.
        let mut raw = std::fs::read_to_string(&path).unwrap();
        raw = raw.replacen("README.md", "READM3.md", 1);
        std::fs::write(&path, raw).unwrap();
        assert!(matches!(
            AuditLedger::verify_file(&path),
            Err(AuditTamperError::HashMismatch { seq: 0, .. })
        ));
    }

    #[test]
    fn new_audit_event_types_serialize_and_verify() {
        let mut ledger = AuditLedger::new();
        let taint = SessionTaint::new();

        let e1 = ledger
            .append(
                AuditEventType::SnapshotCreated,
                "fs__write_file",
                None,
                None,
                &taint,
                vec![],
                serde_json::json!({"snapshot_id": "snap-000001-abcdef"}),
            )
            .unwrap();
        let e2 = ledger
            .append(
                AuditEventType::WorkspaceRewound,
                "capring__rewind",
                None,
                None,
                &taint,
                vec![],
                serde_json::json!({"snapshot_id": "snap-000001-abcdef"}),
            )
            .unwrap();
        let e3 = ledger
            .append(
                AuditEventType::StepUpResolved,
                "github__create_comment",
                Some("allow".to_string()),
                None,
                &taint,
                vec![],
                serde_json::json!({"approved": true}),
            )
            .unwrap();

        assert_eq!(
            serde_json::to_value(e1.event_type).unwrap(),
            serde_json::json!("snapshot_created")
        );
        assert_eq!(
            serde_json::to_value(e2.event_type).unwrap(),
            serde_json::json!("workspace_rewound")
        );
        assert_eq!(
            serde_json::to_value(e3.event_type).unwrap(),
            serde_json::json!("step_up_resolved")
        );
        assert!(AuditLedger::verify_chain(ledger.events()).is_ok());
    }

    #[test]
    fn with_file_rejects_pre_tampered_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut ledger = AuditLedger::with_file(path.clone()).unwrap();
        let taint = SessionTaint::new();
        ledger
            .append(
                AuditEventType::ToolAllowed,
                "fs__read_file",
                Some("allow".to_string()),
                None,
                &taint,
                vec![],
                serde_json::json!({"path": "README.md"}),
            )
            .unwrap();

        let tampered =
            std::fs::read_to_string(&path)
                .unwrap()
                .replacen("README.md", "TAMPERED.md", 1);
        std::fs::write(&path, tampered).unwrap();

        assert!(matches!(
            AuditLedger::with_file(path),
            Err(AuditError::Tampered(AuditTamperError::HashMismatch {
                seq: 0,
                ..
            }))
        ));
    }
}

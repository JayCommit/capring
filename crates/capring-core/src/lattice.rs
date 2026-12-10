//! Dual-layer taint lattice (`Confidentiality` × `Integrity`), sink classes, and session taint state.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::policy::TaskLease;

/// Bell-LaPadula confidentiality level ordered `Public < Internal < Secret`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum Confidentiality {
    #[default]
    Public,
    Internal,
    Secret,
}

impl Confidentiality {
    /// Monotonic lattice join (`max`).
    #[must_use]
    pub fn join(self, other: Self) -> Self {
        std::cmp::max(self, other)
    }
}

impl fmt::Display for Confidentiality {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Public => f.write_str("public"),
            Self::Internal => f.write_str("internal"),
            Self::Secret => f.write_str("secret"),
        }
    }
}

/// Biba integrity level ordered `Untrusted < Mixed < Trusted`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum Integrity {
    Untrusted,
    Mixed,
    #[default]
    Trusted,
}

impl Integrity {
    /// Monotonic lattice meet (`min`).
    #[must_use]
    pub fn meet(self, other: Self) -> Self {
        std::cmp::min(self, other)
    }
}

impl fmt::Display for Integrity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Untrusted => f.write_str("untrusted"),
            Self::Mixed => f.write_str("mixed"),
            Self::Trusted => f.write_str("trusted"),
        }
    }
}

/// Security classification of a tool's side effects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SinkClass {
    #[default]
    ReadOnly,
    LocalWrite,
    ExternalEgress,
    PrivilegedExec,
}

impl fmt::Display for SinkClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadOnly => f.write_str("read_only"),
            Self::LocalWrite => f.write_str("local_write"),
            Self::ExternalEgress => f.write_str("external_egress"),
            Self::PrivilegedExec => f.write_str("privileged_exec"),
        }
    }
}

/// Orthogonal `(Confidentiality, Integrity)` label attached to data and tool responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TaintLabel {
    pub confidentiality: Confidentiality,
    pub integrity: Integrity,
}

/// Errors returned when attempting to mint a [`TaskLease`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LeaseError {
    /// Leases must be minted before any untrusted data enters the session context.
    #[error("cannot mint task lease: session context integrity is already tainted")]
    SessionAlreadyTainted,
    /// Leases cannot use catch-all wildcard patterns that negate least-privilege scoping.
    #[error("cannot mint task lease: overly broad pattern '{pattern}' in {field}")]
    OverlyBroadPattern {
        field: &'static str,
        pattern: String,
    },
}

/// Monotonic session-level taint state tracked across all MCP servers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTaint {
    pub context_confidentiality: Confidentiality,
    pub context_integrity: Integrity,
    pub ingested_sources: BTreeSet<String>,
    pub active_lease: Option<TaskLease>,
}

impl Default for SessionTaint {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionTaint {
    /// Creates a clean trusted session starting at `(Public, Trusted)`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            context_confidentiality: Confidentiality::Public,
            context_integrity: Integrity::Trusted,
            ingested_sources: BTreeSet::new(),
            active_lease: None,
        }
    }

    /// Monotonically updates session confidentiality (`join`) and integrity (`meet`),
    /// recording `source_id` in `ingested_sources`.
    pub fn ingest(&mut self, source_id: impl Into<String>, label: TaintLabel) {
        self.context_confidentiality = self.context_confidentiality.join(label.confidentiality);
        self.context_integrity = self.context_integrity.meet(label.integrity);
        self.ingested_sources.insert(source_id.into());
    }

    /// Mints an active [`TaskLease`], failing if the session is no longer `Trusted`
    /// or if the lease contains overly broad catch-all patterns.
    pub fn mint_lease(&mut self, lease: TaskLease) -> Result<(), LeaseError> {
        if self.context_integrity != Integrity::Trusted {
            return Err(LeaseError::SessionAlreadyTainted);
        }
        lease.validate()?;
        self.active_lease = Some(lease);
        Ok(())
    }

    /// Clears any active [`TaskLease`].
    pub fn clear_lease(&mut self) {
        self.active_lease = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lattice_join_and_meet_basics() {
        assert_eq!(
            Confidentiality::Public.join(Confidentiality::Secret),
            Confidentiality::Secret
        );
        assert_eq!(
            Confidentiality::Internal.join(Confidentiality::Public),
            Confidentiality::Internal
        );
        assert_eq!(
            Integrity::Trusted.meet(Integrity::Untrusted),
            Integrity::Untrusted
        );
        assert_eq!(Integrity::Mixed.meet(Integrity::Trusted), Integrity::Mixed);
    }

    #[test]
    fn lease_minting_requires_trusted_context() {
        let mut taint = SessionTaint::new();
        let lease = TaskLease {
            id: "lease-1".to_string(),
            allowed_tools: vec!["fs__write_file".to_string()],
            allowed_paths: vec!["notes.md".to_string()],
            allowed_exec_patterns: vec![],
        };
        assert!(taint.mint_lease(lease.clone()).is_ok());

        taint.clear_lease();
        taint.ingest(
            "inbox__read",
            TaintLabel {
                confidentiality: Confidentiality::Public,
                integrity: Integrity::Untrusted,
            },
        );
        assert_eq!(
            taint.mint_lease(lease),
            Err(LeaseError::SessionAlreadyTainted)
        );
    }
}

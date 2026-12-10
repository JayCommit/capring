//! CapRing Snapshot: pure-Rust cross-platform content-addressed BLAKE3 workspace rollback.

pub mod store;

pub use store::{
    RewindReport, SnapshotDiff, SnapshotError, SnapshotManifest, SnapshotStore, SnapshotSummary,
};

//! Content-addressed BLAKE3 snapshot store for deterministic workspace rollback.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use thiserror::Error;

const SKIP_DIRS: &[&str] = &[".git", ".capring", "target", "node_modules"];
const HASH_READ_BUF_SIZE: usize = 16 * 1024;
static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Errors returned by [`SnapshotStore`] operations.
#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("snapshot I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("snapshot JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("snapshot not found: '{0}'")]
    SnapshotNotFound(String),
    #[error("missing content-addressed object for hash '{hash}'")]
    MissingObject { hash: String },
    #[error("corrupted content-addressed object: expected '{expected}', got '{actual}'")]
    CorruptedObject { expected: String, actual: String },
    #[error("invalid workspace: {0}")]
    InvalidWorkspace(String),
}

/// Complete immutable manifest for a single workspace checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub id: String,
    pub turn_id: u64,
    pub tool_name: String,
    pub timestamp: String,
    pub files: BTreeMap<String, String>,
}

/// Lightweight summary of a stored snapshot for listing and UI display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotSummary {
    pub id: String,
    pub turn_id: u64,
    pub tool_name: String,
    pub timestamp: String,
    pub file_count: usize,
}

/// File-level delta between two snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotDiff {
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
}

/// Summary of workspace changes performed during [`SnapshotStore::rewind`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewindReport {
    pub snapshot_id: String,
    pub restored_files: Vec<String>,
    pub deleted_files: Vec<String>,
    pub unchanged_files: usize,
}

/// Pure-Rust cross-platform content-addressed BLAKE3 workspace snapshot store.
#[derive(Debug, Clone)]
pub struct SnapshotStore {
    workspace_root: PathBuf,
    io_lock: Arc<Mutex<()>>,
}

impl SnapshotStore {
    /// Initializes a snapshot store under `<workspace_root>/.capring/snapshots/`.
    pub fn new(workspace_root: impl Into<PathBuf>) -> Result<Self, SnapshotError> {
        let workspace_root = workspace_root.into();
        if !workspace_root.exists() {
            return Err(SnapshotError::InvalidWorkspace(format!(
                "workspace path does not exist: {}",
                workspace_root.display()
            )));
        }
        if !workspace_root.is_dir() {
            return Err(SnapshotError::InvalidWorkspace(format!(
                "workspace path is not a directory: {}",
                workspace_root.display()
            )));
        }

        let store = Self {
            workspace_root,
            io_lock: Arc::new(Mutex::new(())),
        };
        fs::create_dir_all(store.objects_dir())?;
        fs::create_dir_all(store.manifests_dir())?;
        Ok(store)
    }

    /// Returns the workspace root directory managed by this store.
    #[must_use]
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Captures a content-addressed checkpoint of all tracked workspace files.
    pub fn checkpoint(
        &self,
        turn_id: u64,
        tool_name: impl Into<String>,
    ) -> Result<SnapshotManifest, SnapshotError> {
        let _guard = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let tool_name = tool_name.into();
        let (workspace_files, _) = self.walk_workspace()?;
        let mut files = BTreeMap::new();

        for (rel_path, abs_path) in workspace_files {
            let bytes = fs::read(&abs_path)?;
            let hash = blake3::hash(&bytes).to_hex().to_string();
            let obj_path = self.object_path(&hash);
            if !obj_path.exists() {
                atomic_write_if_absent(&obj_path, &bytes)?;
            }
            files.insert(rel_path, hash);
        }

        let id = compute_snapshot_id(turn_id, &tool_name, &files);
        let manifest = SnapshotManifest {
            id: id.clone(),
            turn_id,
            tool_name,
            timestamp: chrono::Utc::now().to_rfc3339(),
            files,
        };

        let manifest_json = serde_json::to_string_pretty(&manifest)?;
        atomic_write_replace(&self.manifest_path(&id), manifest_json.as_bytes())?;

        Ok(manifest)
    }

    /// Loads the [`SnapshotManifest`] for `snapshot_id`.
    pub fn load_manifest(&self, snapshot_id: &str) -> Result<SnapshotManifest, SnapshotError> {
        if !is_safe_snapshot_id(snapshot_id) {
            return Err(SnapshotError::SnapshotNotFound(snapshot_id.to_string()));
        }

        let path = self.manifest_path(snapshot_id);
        match fs::read_to_string(&path) {
            Ok(contents) => Ok(serde_json::from_str(&contents)?),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Err(SnapshotError::SnapshotNotFound(snapshot_id.to_string()))
            }
            Err(err) => Err(SnapshotError::Io(err)),
        }
    }

    /// Lists all recorded snapshots sorted deterministically by `id`.
    pub fn list_snapshots(&self) -> Result<Vec<SnapshotSummary>, SnapshotError> {
        let manifests_dir = self.manifests_dir();
        if !manifests_dir.exists() {
            return Ok(Vec::new());
        }

        let mut summaries = Vec::new();
        for entry in fs::read_dir(&manifests_dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let contents = fs::read_to_string(&path)?;
            let manifest: SnapshotManifest = serde_json::from_str(&contents)?;
            summaries.push(SnapshotSummary {
                id: manifest.id,
                turn_id: manifest.turn_id,
                tool_name: manifest.tool_name,
                timestamp: manifest.timestamp,
                file_count: manifest.files.len(),
            });
        }

        summaries.sort_by(|a, b| a.turn_id.cmp(&b.turn_id).then_with(|| a.id.cmp(&b.id)));
        Ok(summaries)
    }

    /// Computes the file-level diff from `from_id` to `to_id`.
    pub fn diff(&self, from_id: &str, to_id: &str) -> Result<SnapshotDiff, SnapshotError> {
        let from = self.load_manifest(from_id)?;
        let to = self.load_manifest(to_id)?;

        let mut added = Vec::new();
        let mut modified = Vec::new();
        let mut deleted = Vec::new();

        for (path, to_hash) in &to.files {
            match from.files.get(path) {
                None => added.push(path.clone()),
                Some(from_hash) if from_hash != to_hash => modified.push(path.clone()),
                Some(_) => {}
            }
        }

        for path in from.files.keys() {
            if !to.files.contains_key(path) {
                deleted.push(path.clone());
            }
        }

        Ok(SnapshotDiff {
            added,
            modified,
            deleted,
        })
    }

    /// Computes a read-only preview of what [`SnapshotStore::rewind`] to `snapshot_id`
    /// would change relative to the current workspace state on disk.
    ///
    /// - `added`: newly created workspace files that rewind will delete.
    /// - `modified`: existing workspace files whose contents differ and will be restored.
    /// - `deleted`: files missing from the workspace that rewind will recreate.
    pub fn preview_rewind_diff(&self, snapshot_id: &str) -> Result<SnapshotDiff, SnapshotError> {
        let _guard = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let manifest = self.load_manifest(snapshot_id)?;
        let (current_files, _) = self.walk_workspace()?;

        let mut added = Vec::new();
        let mut modified = Vec::new();
        let mut deleted = Vec::new();

        for rel_path in current_files.keys() {
            if !manifest.files.contains_key(rel_path) {
                added.push(rel_path.clone());
            }
        }

        for (rel_path, expected_hash) in &manifest.files {
            match current_files.get(rel_path) {
                None => deleted.push(rel_path.clone()),
                Some(abs_path) => {
                    if hash_file(abs_path)? != *expected_hash {
                        modified.push(rel_path.clone());
                    }
                }
            }
        }

        Ok(SnapshotDiff {
            added,
            modified,
            deleted,
        })
    }

    /// Deterministically rewinds the workspace to the exact file tree captured in `snapshot_id`.
    pub fn rewind(&self, snapshot_id: &str) -> Result<RewindReport, SnapshotError> {
        let _guard = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let manifest = self.load_manifest(snapshot_id)?;
        let (current_files, mut current_dirs) = self.walk_workspace()?;

        let mut deleted_files = Vec::new();
        for rel_path in current_files.keys() {
            if !manifest.files.contains_key(rel_path) {
                deleted_files.push(rel_path.clone());
            }
        }

        let mut to_restore: Vec<(&str, &str, Vec<u8>)> = Vec::new();
        let mut unchanged_files = 0usize;

        for (rel_path, expected_hash) in &manifest.files {
            if !is_safe_rel_path(rel_path) {
                return Err(SnapshotError::InvalidWorkspace(format!(
                    "unsafe relative path in manifest: '{rel_path}'"
                )));
            }

            let needs_restore = match current_files.get(rel_path) {
                Some(abs_path) => hash_file(abs_path)? != *expected_hash,
                None => true,
            };

            if needs_restore {
                let obj_path = self.object_path(expected_hash);
                if !is_valid_blake3_hex(expected_hash) || !obj_path.is_file() {
                    return Err(SnapshotError::MissingObject {
                        hash: expected_hash.clone(),
                    });
                }
                let bytes = fs::read(&obj_path)?;
                let actual_hash = blake3::hash(&bytes).to_hex().to_string();
                if actual_hash != *expected_hash {
                    return Err(SnapshotError::CorruptedObject {
                        expected: expected_hash.clone(),
                        actual: actual_hash,
                    });
                }
                to_restore.push((rel_path.as_str(), expected_hash.as_str(), bytes));
            } else {
                unchanged_files += 1;
            }
        }

        for rel_path in &deleted_files {
            if let Some(abs_path) = current_files.get(rel_path) {
                fs::remove_file(abs_path)?;
            }
        }

        let mut restored_files = Vec::with_capacity(to_restore.len());
        for (rel_path, _expected_hash, bytes) in to_restore {
            let dest = ensure_safe_restore_path(&self.workspace_root, rel_path)?;
            if let Ok(meta) = fs::symlink_metadata(&dest) {
                if meta.file_type().is_symlink() {
                    fs::remove_file(&dest)?;
                } else if meta.is_dir() {
                    fs::remove_dir_all(&dest)?;
                }
            }
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&dest, &bytes)?;
            restored_files.push(rel_path.to_string());
        }

        // Remove empty newly created subdirectories deepest-first.
        current_dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
        for dir in current_dirs {
            if dir.is_dir() {
                let _ = fs::remove_dir(&dir);
            }
        }

        Ok(RewindReport {
            snapshot_id: manifest.id,
            restored_files,
            deleted_files,
            unchanged_files,
        })
    }

    fn snapshots_dir(&self) -> PathBuf {
        self.workspace_root.join(".capring").join("snapshots")
    }

    fn objects_dir(&self) -> PathBuf {
        self.snapshots_dir().join("objects")
    }

    fn manifests_dir(&self) -> PathBuf {
        self.snapshots_dir().join("manifests")
    }

    fn object_path(&self, hash: &str) -> PathBuf {
        self.objects_dir().join(hash)
    }

    fn manifest_path(&self, snapshot_id: &str) -> PathBuf {
        self.manifests_dir().join(format!("{snapshot_id}.json"))
    }

    fn walk_workspace(&self) -> Result<(BTreeMap<String, PathBuf>, Vec<PathBuf>), SnapshotError> {
        let mut files = BTreeMap::new();
        let mut dirs = Vec::new();
        walk_dir_recursive(
            &self.workspace_root,
            &self.workspace_root,
            &mut files,
            &mut dirs,
        )?;
        Ok((files, dirs))
    }
}

fn walk_dir_recursive(
    root: &Path,
    dir: &Path,
    files: &mut BTreeMap<String, PathBuf>,
    dirs: &mut Vec<PathBuf>,
) -> Result<(), SnapshotError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_str().is_some_and(|s| SKIP_DIRS.contains(&s)) {
            continue;
        }

        let file_type = entry.file_type()?;
        let path = entry.path();
        if file_type.is_dir() {
            dirs.push(path.clone());
            walk_dir_recursive(root, &path, files, dirs)?;
        } else if file_type.is_file() {
            let rel_path = normalize_rel_path(root, &path)?;
            files.insert(rel_path, path);
        }
    }
    Ok(())
}

fn normalize_rel_path(root: &Path, path: &Path) -> Result<String, SnapshotError> {
    let rel = path.strip_prefix(root).map_err(|err| {
        SnapshotError::InvalidWorkspace(format!(
            "path '{}' escapes workspace '{}': {err}",
            path.display(),
            root.display()
        ))
    })?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        if let Component::Normal(part) = comp {
            parts.push(part.to_string_lossy().into_owned());
        }
    }
    Ok(parts.join("/"))
}

fn ensure_safe_restore_path(root: &Path, rel_path: &str) -> Result<PathBuf, SnapshotError> {
    let segments: Vec<&str> = rel_path.split('/').collect();
    let mut cur = root.to_path_buf();
    for &seg in &segments[..segments.len().saturating_sub(1)] {
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                // Remove symlink directory to prevent symlink traversal outside workspace_root.
                fs::remove_file(&cur).or_else(|_| fs::remove_dir(&cur))?;
            } else if !meta.is_dir() {
                fs::remove_file(&cur)?;
            }
        }
    }
    if let Some(&last) = segments.last() {
        cur.push(last);
    }
    Ok(cur)
}

fn hash_file(path: &Path) -> Result<String, SnapshotError> {
    let mut file = fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; HASH_READ_BUF_SIZE];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn compute_snapshot_id(turn_id: u64, tool_name: &str, files: &BTreeMap<String, String>) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&turn_id.to_le_bytes());
    hasher.update(tool_name.as_bytes());
    hasher.update(b"\0");
    for (rel_path, hash) in files {
        hasher.update(rel_path.as_bytes());
        hasher.update(b"\0");
        hasher.update(hash.as_bytes());
        hasher.update(b"\0");
    }
    let digest = hasher.finalize().to_hex();
    let short_hash = &digest.as_str()[..12];
    format!("snap-{turn_id:06}-{short_hash}")
}

fn unique_temp_path(target: &Path) -> PathBuf {
    let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let name = target.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    target.with_file_name(format!(".{name}.{pid}.{seq}.tmp"))
}

fn atomic_write_if_absent(target: &Path, bytes: &[u8]) -> Result<(), SnapshotError> {
    let tmp = unique_temp_path(target);
    fs::write(&tmp, bytes)?;
    match fs::rename(&tmp, target) {
        Ok(()) => Ok(()),
        Err(err) => {
            let _ = fs::remove_file(&tmp);
            if target.exists() {
                Ok(())
            } else {
                Err(SnapshotError::Io(err))
            }
        }
    }
}

fn atomic_write_replace(target: &Path, bytes: &[u8]) -> Result<(), SnapshotError> {
    let tmp = unique_temp_path(target);
    fs::write(&tmp, bytes)?;
    if let Err(err) = fs::rename(&tmp, target) {
        // On Windows, fs::rename fails if `target` already exists.
        if target.exists() {
            let _ = fs::remove_file(target);
            if let Err(err2) = fs::rename(&tmp, target) {
                let _ = fs::remove_file(&tmp);
                return Err(SnapshotError::Io(err2));
            }
        } else {
            let _ = fs::remove_file(&tmp);
            return Err(SnapshotError::Io(err));
        }
    }
    Ok(())
}

fn is_safe_snapshot_id(snapshot_id: &str) -> bool {
    !snapshot_id.is_empty()
        && !snapshot_id.contains('/')
        && !snapshot_id.contains('\\')
        && !snapshot_id.contains("..")
}

fn is_safe_rel_path(rel_path: &str) -> bool {
    !rel_path.is_empty()
        && !rel_path.starts_with('/')
        && !rel_path.contains('\\')
        && rel_path
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != ".." && !seg.contains(':'))
}

fn is_valid_blake3_hex(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewind_restores_modified_deleted_and_removes_created_files_and_empty_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("a.txt"), b"original A\n\x00\xff").unwrap();
        fs::write(root.join("src/b.txt"), b"original B").unwrap();

        let store = SnapshotStore::new(root).unwrap();
        let snap1 = store.checkpoint(1, "fs__write_file").unwrap();
        assert_eq!(snap1.files.len(), 2);
        assert!(snap1.files.contains_key("a.txt"));
        assert!(snap1.files.contains_key("src/b.txt"));

        // Modify A, delete B, create C inside a brand-new nested directory.
        fs::write(root.join("a.txt"), b"corrupted A").unwrap();
        fs::remove_file(root.join("src/b.txt")).unwrap();
        fs::create_dir_all(root.join("newdir/nested")).unwrap();
        fs::write(root.join("newdir/c.txt"), b"created C").unwrap();
        fs::write(root.join("newdir/nested/d.txt"), b"created D").unwrap();

        let report = store.rewind(&snap1.id).unwrap();
        assert_eq!(report.snapshot_id, snap1.id);
        assert_eq!(
            report.restored_files,
            vec!["a.txt".to_string(), "src/b.txt".to_string()]
        );
        assert_eq!(
            report.deleted_files,
            vec![
                "newdir/c.txt".to_string(),
                "newdir/nested/d.txt".to_string()
            ]
        );
        assert_eq!(report.unchanged_files, 0);

        assert_eq!(
            fs::read(root.join("a.txt")).unwrap(),
            b"original A\n\x00\xff"
        );
        assert_eq!(fs::read(root.join("src/b.txt")).unwrap(), b"original B");
        assert!(!root.join("newdir/c.txt").exists());
        assert!(!root.join("newdir/nested").exists());
        assert!(!root.join("newdir").exists());
    }

    #[test]
    fn diff_reports_added_modified_and_deleted_deterministically() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        fs::write(root.join("keep.txt"), b"same").unwrap();
        fs::write(root.join("mod.txt"), b"v1").unwrap();
        fs::write(root.join("del.txt"), b"bye").unwrap();

        let store = SnapshotStore::new(root).unwrap();
        let s1 = store.checkpoint(1, "fs__write_file").unwrap();

        fs::write(root.join("mod.txt"), b"v2").unwrap();
        fs::remove_file(root.join("del.txt")).unwrap();
        fs::write(root.join("add.txt"), b"new").unwrap();

        let s2 = store.checkpoint(2, "fs__write_file").unwrap();
        let diff = store.diff(&s1.id, &s2.id).unwrap();

        assert_eq!(diff.added, vec!["add.txt".to_string()]);
        assert_eq!(diff.modified, vec!["mod.txt".to_string()]);
        assert_eq!(diff.deleted, vec!["del.txt".to_string()]);

        let list = store.list_snapshots().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].id, s1.id);
        assert_eq!(list[1].id, s2.id);
    }

    #[test]
    fn skipped_directories_are_never_tracked_or_deleted_on_rewind() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        fs::write(root.join("README.md"), b"hello").unwrap();
        fs::create_dir_all(root.join(".git/objects")).unwrap();
        fs::write(root.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
        fs::create_dir_all(root.join("target/debug")).unwrap();
        fs::write(root.join("target/debug/app"), b"bin").unwrap();
        fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
        fs::write(root.join("node_modules/pkg/index.js"), b"module.exports={}").unwrap();

        let store = SnapshotStore::new(root).unwrap();
        fs::write(root.join(".capring/audit.jsonl"), b"{}\n").unwrap();

        let snap = store.checkpoint(1, "fs__write_file").unwrap();
        assert_eq!(snap.files.len(), 1);
        assert!(snap.files.contains_key("README.md"));

        // Add extra files inside skipped directories after the checkpoint.
        fs::write(root.join(".git/extra"), b"git-data").unwrap();
        fs::write(root.join(".capring/extra.txt"), b"capring-data").unwrap();
        fs::write(root.join("target/extra.o"), b"obj").unwrap();
        fs::write(root.join("node_modules/extra.js"), b"dep").unwrap();
        fs::write(root.join("README.md"), b"changed").unwrap();

        let report = store.rewind(&snap.id).unwrap();
        assert_eq!(report.restored_files, vec!["README.md".to_string()]);
        assert!(report.deleted_files.is_empty());

        assert_eq!(fs::read(root.join("README.md")).unwrap(), b"hello");
        assert_eq!(fs::read(root.join(".git/extra")).unwrap(), b"git-data");
        assert_eq!(
            fs::read(root.join(".capring/extra.txt")).unwrap(),
            b"capring-data"
        );
        assert_eq!(fs::read(root.join("target/extra.o")).unwrap(), b"obj");
        assert_eq!(
            fs::read(root.join("node_modules/extra.js")).unwrap(),
            b"dep"
        );
    }

    #[test]
    fn errors_for_invalid_workspace_missing_snapshot_and_missing_object() {
        let tmp = tempfile::tempdir().unwrap();
        let missing_dir = tmp.path().join("does_not_exist");
        assert!(matches!(
            SnapshotStore::new(&missing_dir),
            Err(SnapshotError::InvalidWorkspace(_))
        ));

        let file_path = tmp.path().join("not_a_dir.txt");
        fs::write(&file_path, b"hi").unwrap();
        assert!(matches!(
            SnapshotStore::new(&file_path),
            Err(SnapshotError::InvalidWorkspace(_))
        ));

        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("data.txt"), b"important").unwrap();
        let store = SnapshotStore::new(&ws).unwrap();

        assert!(matches!(
            store.load_manifest("snap-999999-missing"),
            Err(SnapshotError::SnapshotNotFound(_))
        ));

        let snap = store.checkpoint(1, "fs__write_file").unwrap();
        let obj_hash = snap.files.get("data.txt").unwrap().clone();
        fs::remove_file(ws.join(".capring/snapshots/objects").join(&obj_hash)).unwrap();
        fs::write(ws.join("data.txt"), b"mutated").unwrap();

        assert!(matches!(
            store.rewind(&snap.id),
            Err(SnapshotError::MissingObject { hash }) if hash == obj_hash
        ));
    }

    #[test]
    fn rewind_detects_corrupted_object_hash() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("config.txt"), b"trusted-content").unwrap();

        let store = SnapshotStore::new(root).unwrap();
        let snap = store.checkpoint(1, "fs__write_file").unwrap();
        let hash = snap.files.get("config.txt").unwrap().clone();

        // Corrupt the stored content-addressed object.
        fs::write(
            root.join(".capring/snapshots/objects").join(&hash),
            b"tampered-bytes",
        )
        .unwrap();
        fs::write(root.join("config.txt"), b"changed").unwrap();

        assert!(matches!(
            store.rewind(&snap.id),
            Err(SnapshotError::CorruptedObject { expected, .. }) if expected == hash
        ));
    }

    #[test]
    fn concurrent_checkpoints_and_rewinds_are_thread_safe() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("shared.txt"), b"initial").unwrap();

        let store = SnapshotStore::new(root).unwrap();
        let base_snap = store.checkpoint(0, "init").unwrap();

        let mut handles = Vec::new();
        for i in 1..=8u64 {
            let store_clone = store.clone();
            let snap_id = base_snap.id.clone();
            handles.push(std::thread::spawn(move || {
                store_clone
                    .checkpoint(i, format!("fs__write_file_{i}"))
                    .expect("concurrent checkpoint must succeed");
                store_clone
                    .rewind(&snap_id)
                    .expect("concurrent rewind must succeed");
            }));
        }
        for h in handles {
            h.join().expect("thread should not panic");
        }
        assert_eq!(fs::read(root.join("shared.txt")).unwrap(), b"initial");
    }

    #[test]
    fn preview_rewind_diff_reports_changes_without_mutating_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("keep.txt"), b"same").unwrap();
        fs::write(root.join("mod.txt"), b"original").unwrap();
        fs::write(root.join("gone.txt"), b"original gone").unwrap();

        let store = SnapshotStore::new(root).unwrap();
        let snap = store.checkpoint(1, "fs__write_file").unwrap();

        fs::write(root.join("mod.txt"), b"changed").unwrap();
        fs::remove_file(root.join("gone.txt")).unwrap();
        fs::write(root.join("new.txt"), b"created").unwrap();

        let preview = store.preview_rewind_diff(&snap.id).unwrap();
        assert_eq!(preview.added, vec!["new.txt".to_string()]);
        assert_eq!(preview.modified, vec!["mod.txt".to_string()]);
        assert_eq!(preview.deleted, vec!["gone.txt".to_string()]);

        // Must be strictly read-only: workspace still has mutated state until rewind() is called.
        assert_eq!(fs::read(root.join("mod.txt")).unwrap(), b"changed");
        assert!(!root.join("gone.txt").exists());
        assert!(root.join("new.txt").exists());
    }
}

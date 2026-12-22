// SPDX-License-Identifier: AGPL-3.0-only
//! A published version must always have its data: every version this
//! device names in a file list can be fetched from it or from a storage.
//!
//! A file can change at any moment after the scan. The new versions of small
//! files are sealed into `<home>/publish-staging` (the storage layout of
//! objects) before a file list names them. The upload reads those copies and
//! peers are served from them, so an edit of the file takes nothing away;
//! a sealed version the file has moved on from is still uploaded
//! (`FolderState::owed`). Larger files are listed from the file itself, so
//! that peers need not wait for the upload; a version that is neither sealed
//! nor stored and whose file has changed since the scan is left out of the
//! list (the path keeps what the last list said). The copies go once a
//! storage holds them (`gc_block_cache`).

use super::block_cache::cache_path;
use super::*;
use crate::manifest3::{FileEntry as Listed, FolderManifests};
use std::io::Write;

/// Sealed copies of versions, inside the device directory.
pub(super) const STAGING_DIR: &str = "publish-staging";
/// Larger files are not copied.
pub(super) const STAGE_FILE_MAX: u64 = 16 << 20;
/// The most the sealed copies take on this device's disk.
const STAGE_TOTAL_MAX: u64 = 512 << 20;
/// Disk space sealing always leaves free.
const STAGE_FREE_RESERVE: u64 = 1 << 30;

/// Write a sealed copy (nothing if an intact one is there). Made durable by
/// `sync_staged`, once for all copies of a push. Returns the path written.
fn put_staged(root: &Path, object: &ObjectName, ct: &[u8]) -> Result<Option<PathBuf>> {
    let path = cache_path(root, object);
    if fs::read(&path).is_ok_and(|b| b == ct) {
        return Ok(None);
    }
    let dir = path.parent().ok_or_else(|| anyhow!("bad staging path"))?;
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".{}.tmp-{:016x}", object, rand::random::<u64>()));
    fs::File::create(&tmp)
        .and_then(|mut f| f.write_all(ct))
        .with_context(|| format!("write temporary file {}", tmp.display()))?;
    fs::rename(&tmp, &path).with_context(|| format!("rename into {}", path.display()))?;
    Ok(Some(path))
}

/// Put the copies just written, and their names, on disk: one `syncfs`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn sync_staged(root: &Path, _written: &[PathBuf]) -> Result<()> {
    use std::os::fd::AsRawFd;
    let dir = fs::File::open(root).with_context(|| format!("open {}", root.display()))?;
    // The system call itself: Android's C library has no `syncfs` below
    // API 28.
    // SAFETY: `syncfs` only reads the descriptor, which `dir` keeps open.
    if unsafe { libc::syscall(libc::SYS_syncfs, dir.as_raw_fd()) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("sync {}", root.display()));
    }
    Ok(())
}

/// Without `syncfs`: each copy just written.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn sync_staged(_root: &Path, written: &[PathBuf]) -> Result<()> {
    for path in written {
        fs::OpenOptions::new()
            .write(true)
            .open(path)
            .and_then(|f| f.sync_all())
            .with_context(|| format!("sync {}", path.display()))?;
    }
    Ok(())
}

impl Engine {
    pub(super) fn staging_root(&self) -> PathBuf {
        self.home.join(STAGING_DIR)
    }

    /// A sealed copy, if this device has an intact one. A damaged copy is
    /// removed, so that it is not taken for one by `has_staged`.
    pub(super) fn staged_object(&self, object: &ObjectName) -> Option<Vec<u8>> {
        let path = cache_path(&self.staging_root(), object);
        let bytes = fs::read(&path).ok()?;
        if ObjectName::from_bytes(&crypto::hash(&bytes)) != *object {
            let _ = fs::remove_file(&path);
            return None;
        }
        Some(bytes)
    }

    /// Whether the copies of `f` are there, by name and size only: they are
    /// read and hashed when uploaded or served.
    fn has_staged(&self, f: &FileState) -> bool {
        let root = self.staging_root();
        f.chunks.iter().all(|c| {
            fs::metadata(cache_path(&root, &c.object)).is_ok_and(|m| m.is_file() && m.len() > 0)
        })
    }

    /// Seal the blocks of one file, each checked against what the scan found;
    /// a file that changed since is left unsealed.
    fn seal_file(
        &self,
        fk: &FolderKeys,
        root: &Path,
        state: &FolderState,
        f: &FileState,
        used: &mut u64,
        written: &mut Vec<PathBuf>,
    ) -> Result<()> {
        if self.stage_fault.as_deref() == Some(f.path.as_str()) {
            bail!("injected staging failure");
        }
        let staging = self.staging_root();
        let handle = fs::File::open(self.disk_of(root, state, &f.path))?;
        let params = self.chunker_for(f.size, fk);
        let mut expected = f.chunks.iter();
        for chunk in Chunker::new(std::io::BufReader::new(handle), params)? {
            let (chunk, Some(c)) = (chunk?, expected.next()) else {
                break;
            };
            if ChunkId::from_bytes(&crypto::keyed_hash(&fk.hash, &chunk)) != c.chunk {
                break;
            }
            let ct =
                crate::chunk_seal::seal_chunk(fk, &self.vault.vault_id, &c.chunk, c.epoch, &chunk)?;
            if ObjectName::from_bytes(&crypto::hash(&ct)) != c.object {
                break;
            }
            written.extend(put_staged(&staging, &c.object, &ct)?);
            *used += ct.len() as u64;
        }
        Ok(())
    }

    /// The files whose version in `state` this device has not listed yet.
    /// Versions written by others are theirs to hold.
    fn unlisted<'a>(
        &self,
        manifests: &FolderManifests,
        state: &'a FolderState,
    ) -> Result<Vec<&'a FileState>> {
        let own = manifests.views.get(&self.me3());
        let mut out = Vec::new();
        for f in state.files.values() {
            if f.deleted || f.chunks.is_empty() || f.modified_by != self.vault.device_id {
                continue;
            }
            let listed = match own.and_then(|v| v.files.get(&f.path)) {
                Some(e) if !e.deleted => {
                    e.content_hash == Listed::from_state(f, false)?.content_hash
                }
                _ => false,
            };
            if !listed {
                out.push(f);
            }
        }
        Ok(out)
    }

    /// Seal the new versions of small files that no storage holds yet, each
    /// block checked against what the scan found, and remember them in
    /// `state.owed` until a storage has them. A file that changed since the
    /// scan is left unsealed.
    pub(super) fn stage_for_publish(
        &self,
        rec: &FolderRecord,
        root: &Path,
        state: &mut FolderState,
        manifests: &FolderManifests,
    ) -> Result<()> {
        let view = self.view3()?;
        let stored = |f: &FileState| {
            f.chunks.iter().all(|c| {
                !self
                    .block_copies3(&view, &rec.folder_id, &c.object)
                    .is_empty()
            })
        };
        // Stored now, or the copies are gone: nothing left to upload. The
        // list is changed in place: an error below must not empty it.
        let before = state.owed.len();
        state.owed.retain(|f| !stored(f) && self.has_staged(f));
        let mut changed = state.owed.len() != before;
        let new: Vec<FileState> = self
            .unlisted(manifests, state)?
            .into_iter()
            .filter(|f| f.size <= self.stage_file_max)
            .filter(|f| !state.owed.iter().any(|o| o.chunks == f.chunks) && !stored(f))
            .cloned()
            .collect();
        let staging = self.staging_root();
        let mut written = Vec::new();
        if !new.is_empty() {
            let fk = self.folder_keys(rec)?;
            let mut used: u64 = walkdir::WalkDir::new(&staging)
                .into_iter()
                .filter_map(|e| e.ok())
                .filter_map(|e| e.metadata().ok())
                .filter(|m| m.is_file())
                .map(|m| m.len())
                .sum();
            let free = crate::freespace::space_at(&self.home).map(|s| s.free);
            let room = free.map_or(STAGE_TOTAL_MAX, |free| {
                STAGE_TOTAL_MAX.min(used + free.saturating_sub(STAGE_FREE_RESERVE))
            });
            for f in new {
                // Another request waits: the rest is listed from the files.
                if crate::yielding::due() {
                    break;
                }
                if used + f.size > room {
                    continue;
                }
                // One file that cannot be sealed does not stop the others.
                if let Err(e) = self.seal_file(&fk, root, state, &f, &mut used, &mut written) {
                    log::warn!("push {}: {} not sealed: {e:#}", rec.name, f.path);
                    continue;
                }
                if f.chunks
                    .iter()
                    .all(|c| self.staged_object(&c.object).is_some())
                {
                    state.owed.push(f);
                    changed = true;
                }
            }
        }
        // On disk before a file list relies on them.
        let synced = if written.is_empty() {
            Ok(())
        } else {
            sync_staged(&staging, &written)
        };
        if changed {
            // Kept also when the upload fails.
            self.save_state(&rec.folder_id, state)?;
        }
        synced
    }

    /// The paths whose new version must not be named: the file is no longer
    /// as the scan saw it, and some block is neither on a storage nor kept
    /// here apart from the file.
    pub(super) fn withheld_versions(
        &self,
        rec: &FolderRecord,
        root: &Path,
        state: &FolderState,
    ) -> Result<BTreeSet<String>> {
        let manifests = self.load_manifests(&members3::bin(&rec.folder_id)?);
        let mut out = BTreeSet::new();
        let changed: Vec<&FileState> = self
            .unlisted(&manifests, state)?
            .into_iter()
            .filter(|f| !self.unchanged_since_scan(root, state, f))
            .collect();
        if changed.is_empty() {
            return Ok(out);
        }
        let view = self.view3()?;
        let encrypted_here = self.mount_is_encrypted(&rec.folder_id);
        for f in changed {
            let kept = f.chunks.iter().all(|c| {
                self.stored_now.contains(&c.object)
                    || !self
                        .block_copies3(&view, &rec.folder_id, &c.object)
                        .is_empty()
                    || if encrypted_here {
                        self.cached_object(&c.object).is_some()
                    } else {
                        self.staged_object(&c.object).is_some()
                    }
            });
            if !kept {
                out.insert(f.path.clone());
            }
        }
        Ok(out)
    }

    fn unchanged_since_scan(&self, root: &Path, state: &FolderState, f: &FileState) -> bool {
        let Some(ix) = state.local_index.get(&f.path) else {
            return false;
        };
        ix.content_hash == f.content_hash
            && fs::symlink_metadata(self.disk_of(root, state, &f.path))
                .is_ok_and(|md| md.len() == ix.size && mtime_ns_of(&md) == ix.mtime)
    }
}

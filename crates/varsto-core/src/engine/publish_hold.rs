// SPDX-License-Identifier: AGPL-3.0-only
//! A published version must always have its data: every version this
//! device names in a file list can be fetched from it or from a storage.
//!
//! A file can change at any moment after the scan. Before a file list goes
//! out ahead of the upload (spec section 77.23), the new versions of small
//! files are sealed into `<home>/publish-staging` (the storage layout of
//! objects). The upload reads those copies and peers are served from them,
//! so an edit of the file takes nothing away. A version that is neither
//! sealed nor stored is left out of the list: the path keeps what the last
//! list said, until the upload has stored the new content. The copies go
//! once a storage holds them (`gc_block_cache`).

use super::block_cache::{cache_path, put_cached};
use super::*;
use crate::manifest3::FileEntry as Listed;
use crate::record::Id16;

/// Sealed copies of versions, inside the device directory.
pub(super) const STAGING_DIR: &str = "publish-staging";
/// Larger files are not copied: they are listed once uploaded.
const STAGE_FILE_MAX: u64 = 16 << 20;
/// The most the sealed copies take on this device's disk.
const STAGE_TOTAL_MAX: u64 = 512 << 20;

impl Engine {
    pub(super) fn staging_root(&self) -> PathBuf {
        self.home.join(STAGING_DIR)
    }

    /// A sealed copy, if this device has an intact one.
    pub(super) fn staged_object(&self, object: &ObjectName) -> Option<Vec<u8>> {
        let bytes = fs::read(cache_path(&self.staging_root(), object)).ok()?;
        (ObjectName::from_bytes(&crypto::hash(&bytes)) == *object).then_some(bytes)
    }

    /// The files whose version in `state` this device has not listed yet.
    /// Versions written by others are theirs to hold.
    fn unlisted<'a>(&self, folder: &Id16, state: &'a FolderState) -> Result<Vec<&'a FileState>> {
        let manifests = self.load_manifests(folder);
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
    /// block checked against what the scan found. A file that changed since
    /// is left unsealed.
    pub(super) fn stage_for_publish(
        &self,
        rec: &FolderRecord,
        root: &Path,
        state: &FolderState,
    ) -> Result<()> {
        let folder = members3::bin(&rec.folder_id)?;
        let mut new = self.unlisted(&folder, state)?;
        new.retain(|f| f.size <= STAGE_FILE_MAX);
        if new.is_empty() {
            return Ok(());
        }
        let view = self.view3()?;
        let fk = self.folder_keys(rec)?;
        let staging = self.staging_root();
        let mut used: u64 = walkdir::WalkDir::new(&staging)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter_map(|e| e.metadata().ok())
            .filter(|m| m.is_file())
            .map(|m| m.len())
            .sum();
        for f in new {
            let stored = f.chunks.iter().all(|c| {
                !self
                    .block_copies3(&view, &rec.folder_id, &c.object)
                    .is_empty()
            });
            if stored || used + f.size > STAGE_TOTAL_MAX {
                continue;
            }
            let Ok(handle) = fs::File::open(self.disk_of(root, state, &f.path)) else {
                continue;
            };
            let params = self.chunker_for(f.size, &fk);
            let mut expected = f.chunks.iter();
            for chunk in Chunker::new(std::io::BufReader::new(handle), params)? {
                let (Ok(chunk), Some(c)) = (chunk, expected.next()) else {
                    break;
                };
                if ChunkId::from_bytes(&crypto::keyed_hash(&fk.hash, &chunk)) != c.chunk {
                    break;
                }
                let ct = crate::chunk_seal::seal_chunk(
                    &fk,
                    &self.vault.vault_id,
                    &c.chunk,
                    c.epoch,
                    &chunk,
                )?;
                if ObjectName::from_bytes(&crypto::hash(&ct)) != c.object {
                    break;
                }
                put_cached(&staging, &c.object, &ct)?;
                used += ct.len() as u64;
            }
        }
        Ok(())
    }

    /// The paths whose new version must not be named now: some block is
    /// neither on a storage nor kept here apart from the file. Unless
    /// `strict`, a file that is still as the scan saw it counts as held.
    pub(super) fn withheld_versions(
        &self,
        rec: &FolderRecord,
        root: &Path,
        state: &FolderState,
        strict: bool,
    ) -> Result<BTreeSet<String>> {
        let folder = members3::bin(&rec.folder_id)?;
        let new = self.unlisted(&folder, state)?;
        let mut out = BTreeSet::new();
        if new.is_empty() {
            return Ok(out);
        }
        let view = self.view3()?;
        let encrypted_here = self.mount_is_encrypted(&rec.folder_id);
        for f in new {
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
            if !kept && (strict || !self.unchanged_since_scan(root, state, f)) {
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

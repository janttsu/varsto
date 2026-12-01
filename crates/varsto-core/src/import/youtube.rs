// SPDX-License-Identifier: AGPL-3.0-only
//! The spool directory of a YouTube job as an import source
//! (`engine::youtube`). It holds downloaded videos under the names they get
//! in the folder (`<channel>/<date> <title> [<id>].<ext>`); a file's
//! content id is `youtube:<video id>:<suffix>` (`crate::youtube::content_id`),
//! so the import book says which videos are in the folder whatever their
//! titles became. The source's identity is the job's canonical address:
//! two devices following the same channel fill the same folder.
//!
//! Only the files the job names are listed (completed downloads); yt-dlp's
//! work directory (`.varsto-work`) is never listed.
//!
//! A GoPro job's spool is the same kind of source ([`SpoolSource::open_gopro`]):
//! its identity is `gopro:<camera network name>`, and the content id of each
//! file comes from the job (`gopro:<dir>/<name>:<size>:<mtime>`), not from
//! the file's name.

use super::{dir, Delivery, ImportSource, ListedItem, Listing, Note, SourceInfo, Verdict, Wanted};
use anyhow::{bail, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub struct SpoolSource {
    root: PathBuf,
    info: SourceInfo,
    only: BTreeSet<String>,
    /// GoPro: the content id of each path (the job knows it).
    ids: Option<BTreeMap<String, String>>,
    /// (size, mtime) of each listed path, checked again when it is read.
    listed: BTreeMap<String, (u64, i64)>,
}

/// The identity of a job's source.
pub fn identity(canonical_url: &str) -> String {
    format!("youtube:{canonical_url}")
}

/// The identity of a GoPro job's source: the camera, by its network name.
pub fn gopro_identity(ssid: &str) -> String {
    format!("gopro:{ssid}")
}

impl SpoolSource {
    /// `only`: the paths (relative to `dir`) to list.
    pub fn open(
        dir: &Path,
        canonical_url: &str,
        label: &str,
        only: BTreeSet<String>,
    ) -> Result<SpoolSource> {
        let root = dir.canonicalize().map_err(|e| {
            anyhow::anyhow!("the download directory {} is not there: {e}", dir.display())
        })?;
        if !root.is_dir() {
            bail!("{} is not a directory", root.display());
        }
        let id = identity(canonical_url);
        Self::build(
            root,
            super::KIND_YOUTUBE,
            id,
            canonical_url,
            label,
            only,
            None,
        )
    }

    /// A GoPro job's spool: `ids` gives the content id of each path in
    /// `only`; `ssid` names the camera's Wi-Fi network.
    pub fn open_gopro(
        dir: &Path,
        ssid: &str,
        label: &str,
        ids: BTreeMap<String, String>,
    ) -> Result<SpoolSource> {
        let root = dir.canonicalize().map_err(|e| {
            anyhow::anyhow!("the download directory {} is not there: {e}", dir.display())
        })?;
        if !root.is_dir() {
            bail!("{} is not a directory", root.display());
        }
        let only = ids.keys().cloned().collect();
        Self::build(
            root,
            super::KIND_GOPRO,
            gopro_identity(ssid),
            ssid,
            label,
            only,
            Some(ids),
        )
    }

    fn build(
        root: PathBuf,
        kind: &'static str,
        id: String,
        display: &str,
        label: &str,
        only: BTreeSet<String>,
        ids: Option<BTreeMap<String, String>>,
    ) -> Result<SpoolSource> {
        Ok(SpoolSource {
            info: SourceInfo {
                kind,
                identity: vec![id.clone()],
                display: display.to_string(),
                default_folder: super::folder_name_from(label),
                instance: id,
                instance_name: root.display().to_string(),
                repositories: BTreeMap::new(),
                dead: Default::default(),
                local_path: Some(root.clone()),
            },
            root,
            only,
            ids,
            listed: BTreeMap::new(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// The content id of a path in the spool, from the `[<id>]` in its name.
pub fn path_content_id(path: &str) -> Option<String> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let vid = crate::youtube::id_from_filename(name)?;
    let suffix = crate::youtube::suffix_after_id(name, &vid)?;
    Some(crate::youtube::content_id(&vid, suffix))
}

impl ImportSource for SpoolSource {
    fn info(&self) -> &SourceInfo {
        &self.info
    }

    fn list(&mut self) -> Result<Listing> {
        let mut listing = Listing {
            tree_ref: format!("listed {}", crate::util::now_utc()),
            ..Default::default()
        };
        self.listed.clear();
        for path in &self.only {
            if let Err(e) = crate::util::check_rel_path(path) {
                listing.skipped.push(Note {
                    path: path.clone(),
                    reason: format!("the name cannot be used in Varsto: {e}"),
                });
                continue;
            }
            let id = match &self.ids {
                Some(ids) => ids.get(path).cloned(),
                None => path_content_id(path),
            };
            let Some(id) = id else {
                listing.skipped.push(Note {
                    path: path.clone(),
                    reason: if self.ids.is_some() {
                        "the job does not know this file".into()
                    } else {
                        "no video id in the name".into()
                    },
                });
                continue;
            };
            let p = crate::util::safe_join(&self.root, path)?;
            let md = match std::fs::symlink_metadata(&p) {
                Ok(m) if m.file_type().is_file() => m,
                Ok(_) => {
                    listing.skipped.push(Note {
                        path: path.clone(),
                        reason: "not a regular file".into(),
                    });
                    continue;
                }
                Err(_) => continue,
            };
            let mtime = dir::mtime_ns(&md);
            self.listed.insert(path.clone(), (md.len(), mtime));
            listing.items.push(ListedItem {
                path: path.clone(),
                id,
                size: Some(md.len()),
                mtime_ns: Some(mtime),
                check: None,
                present: true,
            });
        }
        Ok(listing)
    }

    fn deliver(&mut self, wanted: &[Wanted], sink: &mut super::Sink) -> Result<()> {
        let mut order: Vec<usize> = (0..wanted.len()).collect();
        order.sort_by(|a, b| wanted[*a].path.cmp(&wanted[*b].path));
        for i in order {
            let w = &wanted[i];
            let verdict = match dir::open_inside(&self.root, &w.path) {
                Ok(Some((mut f, md))) => {
                    let same = self
                        .listed
                        .get(&w.path)
                        .is_some_and(|(s, m)| *s == md.len() && *m == dir::mtime_ns(&md));
                    if !same {
                        sink(
                            i,
                            Delivery::Failed("changed while importing; it is read again".into()),
                        )?
                    } else {
                        sink(
                            i,
                            Delivery::Content {
                                reader: &mut f,
                                mtime_ns: Some(dir::mtime_ns(&md)),
                                retry: false,
                            },
                        )?
                    }
                }
                Ok(None) => sink(i, Delivery::Missing)?,
                Err(e) => sink(i, Delivery::Failed(format!("cannot be read: {e:#}")))?,
            };
            if verdict == Verdict::Stop {
                break;
            }
        }
        Ok(())
    }

    fn wants_source_hash(&self) -> bool {
        true
    }
}

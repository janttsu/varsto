// SPDX-License-Identifier: AGPL-3.0-only
//! An untrusted server of the owner's in two commands (F-045, "untrusted
//! server"; `docs/spec/alpha-0-format.md`).
//!
//! The owner reaches a directory on the server as one of its storages (for
//! example over rclone sftp). `server_invite` (owner) makes the keys of a
//! member device for one folder, shares that folder with it as an editor
//! (`share_add`), optionally enrols a keyless replica, and returns one
//! token. `server_join` (on the server) keeps those keys under the server's
//! passphrase, accepts the share through the same directory used locally
//! (under the owner's name for it, so both sides' claims name one storage),
//! attaches the folder in plaintext and, when asked, sets up the replica.
//!
//! The server gets the keys of the shared folder only. It never gets the
//! vault key or another folder's key: the other folders it may hold reach
//! it only as ciphertext, on the owner's storage or in its replica.
//!
//! The token is a bearer secret (it carries the member's private keys and,
//! with a replica, the replica's keys): it replaces the request code and
//! the two comparisons of six words of `share request`/`share create`/
//! `share accept`. Give it to the server over a channel you trust (an SSH
//! session) and only once.

use super::*;
use crate::share::ShareRole;
use crate::vault::ShareRequest;
use base64::Engine as _;

/// Prefix of an invitation token.
pub const SERVER_INVITE_PREFIX: &str = "vsv1.";

/// What an invitation carries.
#[derive(Clone, Serialize, Deserialize)]
pub struct ServerInvite {
    pub vault_id: String,
    /// The shared folder's name.
    pub folder: String,
    /// The owner's name of the storage that is a directory on the server.
    pub storage: String,
    /// The six words of the owner device that shared the folder.
    pub owner_words: String,
    /// The server's device name.
    pub name: String,
    /// The member device's signing key (hex).
    pub signing_hex: String,
    /// The member device's KEM secret (hex).
    pub kem_hex: String,
    /// A replica token with the replica's signing key, already enrolled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replica: Option<String>,
}

crate::redacted_debug!(ServerInvite { vault_id, folder, storage, owner_words, name ; signing_hex, kem_hex, replica });

impl ServerInvite {
    pub fn encode(&self) -> String {
        let json = serde_json::to_vec(self).unwrap_or_default();
        format!(
            "{SERVER_INVITE_PREFIX}{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json)
        )
    }

    pub fn decode(s: &str) -> Result<ServerInvite> {
        let body = s
            .trim()
            .strip_prefix(SERVER_INVITE_PREFIX)
            .ok_or_else(|| anyhow!("not a server invitation (expected the vsv1. prefix)"))?;
        let json = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| anyhow!("the server invitation is damaged"))?;
        let inv: ServerInvite = serde_json::from_slice(&json)
            .map_err(|_| anyhow!("the server invitation is damaged"))?;
        crate::names::check_display_name(&inv.name)?;
        Ok(inv)
    }
}

/// What `server_join` did.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServerJoined {
    pub device: String,
    pub folder: String,
    pub folder_path: String,
    pub storage: String,
    /// The replica's storage name (`replica:<id>`), when one was set up.
    pub replica: Option<String>,
}

impl Engine {
    /// Owner: invite an untrusted server of the owner's (`name`) to hold
    /// `folder` in plaintext through `storage`, a directory on that server
    /// this device reaches. With `replica`, the token also sets up a
    /// keyless replica of that storage on the server, enrolled here at
    /// once. Returns the token (a bearer secret).
    pub fn server_invite(
        &mut self,
        folder: &str,
        storage: &str,
        name: &str,
        replica: bool,
    ) -> Result<String> {
        crate::logged_op!("server invite", folder, {
            self.server_invite_inner(folder, storage, name, replica)
        })
    }

    fn server_invite_inner(
        &mut self,
        folder: &str,
        storage: &str,
        name: &str,
        replica: bool,
    ) -> Result<String> {
        if self.vault.member {
            bail!("a member device cannot invite a server");
        }
        crate::names::check_display_name(name)?;
        let spec = self
            .config
            .storages
            .iter()
            .find(|s| s.name() == storage)
            .ok_or_else(|| anyhow!("no storage named {storage} (`varsto storage list`)"))?;
        if spec.is_data_only() || spec.is_cold() || spec.is_carrier() {
            bail!("{storage} cannot carry a shared folder: it must be a hot storage that keeps records");
        }
        // Its copies count for removing another only once read back and
        // hashed: the server may delete or change what it holds.
        if !self.storage_settings(storage).untrusted {
            self.set_storage_untrusted(storage, true)?;
        }
        let (signing_hex, kem_hex, code) = ShareRequest::fresh_keys(name);
        // The replica first: a failure there leaves no editor behind; a
        // failed share takes the replica out again (its key was never
        // given to anyone).
        let replica = if replica {
            let signer = crypto::SigningKey::generate();
            let id = self.replica_enrol(&format!("{name} replica"), &signer.public())?;
            let mut t = replica::token_for(self.root_key(), &self.vault.vault_id);
            t.signing_hex = Some(hex::encode(signer.to_bytes()));
            Some((id, t.encode()))
        } else {
            None
        };
        let added = match self.share_add(folder, &code, None, ShareRole::Editor) {
            Ok(a) => a,
            Err(e) => {
                if let Some((id, _)) = &replica {
                    let _ = self.replica_remove(&hex::encode(id));
                }
                return Err(e);
            }
        };
        let replica = replica.map(|(_, t)| t);
        Ok(ServerInvite {
            vault_id: self.vault.vault_id.to_string(),
            folder: added.folder,
            storage: storage.to_string(),
            owner_words: added.owner_fingerprint,
            name: name.to_string(),
            signing_hex,
            kem_hex,
            replica,
        }
        .encode())
    }

    /// On the server: join with the owner's invitation. `store` is the
    /// local directory the owner reaches as its storage, `folder_path`
    /// where the shared folder's files go, `replica_target` (with an
    /// invitation that carries a replica) a directory of its own for the
    /// replica's copy of the storage. Returns the member engine.
    pub fn server_join(
        home: &Path,
        passphrase: &str,
        invite: &str,
        store: &Path,
        folder_path: &Path,
        replica_target: Option<&Path>,
    ) -> Result<(Engine, ServerJoined)> {
        let inv = ServerInvite::decode(invite)?;
        if replica_target.is_some() && inv.replica.is_none() {
            bail!("this invitation carries no replica: ask the owner for one made with --replica");
        }
        let spec = StorageSpec::LocalDir {
            name: inv.storage.clone(),
            path: store.to_path_buf(),
            cold: false,
            carrier: false,
            place: String::new(),
            min_free: None,
        };
        // Before anything is written: the directory must hold this vault.
        let meta: VaultMeta = serde_json::from_slice(
            &spec
                .open()?
                .get(VaultMeta::STORAGE_KEY)?
                .ok_or_else(|| anyhow!("{} holds no vault", store.display()))?,
        )?;
        if meta.vault_id.to_string() != inv.vault_id {
            bail!(
                "{} holds another vault than the invitation's",
                store.display()
            );
        }
        // The replica's token and target are checked before anything is
        // written too: a refusal after the join would leave a member home
        // that a second run refuses.
        let replica_plan = match (replica_target, &inv.replica) {
            (Some(target), Some(tok)) => {
                let tok = replica::ReplicaToken::decode(tok)?;
                let target = StorageSpec::LocalDir {
                    name: "replica-target".into(),
                    path: target.to_path_buf(),
                    cold: false,
                    carrier: false,
                    place: String::new(),
                    min_free: None,
                };
                fs::create_dir_all(target_path(&target))?;
                replica::Replica::check_target(&spec, &target)?;
                if replica::exists(home) {
                    bail!("{} already holds a replica", home.display());
                }
                Some((tok, target))
            }
            _ => None,
        };
        ShareRequest::import(home, passphrase, &inv.name, &inv.signing_hex, &inv.kem_hex)?;
        let mut engine = match Engine::accept_share(
            home,
            &inv.name,
            passphrase,
            Some(&inv.owner_words),
            spec.clone(),
        ) {
            Ok(e) => e,
            Err(e) => {
                // The request was the invitation's: taken out again, so
                // that the same command can be run again.
                let _ = fs::remove_file(home.join(ShareRequest::FILE));
                return Err(e);
            }
        };
        engine.attach_folder(&inv.folder, folder_path, false)?;
        let mut replica_name = None;
        if let Some((tok, target)) = replica_plan {
            let r =
                replica::Replica::init(home, &format!("{} replica", inv.name), &tok, spec, target)?;
            replica_name = Some(r.storage_name());
        }
        Ok((
            engine,
            ServerJoined {
                device: inv.name,
                folder: inv.folder,
                folder_path: folder_path.display().to_string(),
                storage: inv.storage,
                replica: replica_name,
            },
        ))
    }
}

fn target_path(spec: &StorageSpec) -> PathBuf {
    match spec {
        StorageSpec::LocalDir { path, .. } => path.clone(),
        _ => PathBuf::new(),
    }
}

//! Enclave Link for Swift: the remote store is a foreign trait implemented in Swift
//! (iCloud Drive), the engine runs in the core (sync.md).

use std::path::Path;
use std::sync::Arc;

use zeroenclave_core::link::engine as eng;
use zeroenclave_core::link::remote as rem;
use zeroenclave_core::link::state as lst;

use crate::{path, Result, VaultHandle};

/// Errors a `RemoteStore` reports (sync.md §3).
#[derive(Debug, thiserror::Error, uniffi::Error, PartialEq, Eq)]
pub enum RemoteStoreError {
    #[error("remote storage is not available")]
    Unavailable,
    #[error("remote storage is full")]
    QuotaExceeded,
    #[error("this device has no space left")]
    DeviceFull,
    #[error("not found on the remote storage")]
    NotFound,
    #[error("remote storage operation failed")]
    Failed,
    #[error("remote storage is busy")]
    Busy,
    #[error("remote storage is damaged")]
    Damaged,
    #[error("link key has changed")]
    KeyChanged,
    #[error("remote storage refused this device")]
    Refused,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for RemoteStoreError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed
    }
}

impl From<RemoteStoreError> for rem::RemoteError {
    fn from(e: RemoteStoreError) -> Self {
        match e {
            RemoteStoreError::Unavailable => Self::Unavailable,
            RemoteStoreError::QuotaExceeded => Self::QuotaExceeded,
            RemoteStoreError::DeviceFull => Self::DeviceFull,
            RemoteStoreError::NotFound => Self::NotFound,
            RemoteStoreError::Failed => Self::Failed,
            RemoteStoreError::Busy => Self::Busy,
            RemoteStoreError::Damaged => Self::Damaged,
            RemoteStoreError::KeyChanged => Self::KeyChanged,
            RemoteStoreError::Refused => Self::Refused,
        }
    }
}

impl From<rem::RemoteError> for RemoteStoreError {
    fn from(e: rem::RemoteError) -> Self {
        match e {
            rem::RemoteError::Unavailable => Self::Unavailable,
            rem::RemoteError::QuotaExceeded => Self::QuotaExceeded,
            rem::RemoteError::DeviceFull => Self::DeviceFull,
            rem::RemoteError::NotFound => Self::NotFound,
            rem::RemoteError::Failed => Self::Failed,
            rem::RemoteError::Busy => Self::Busy,
            rem::RemoteError::Damaged => Self::Damaged,
            rem::RemoteError::KeyChanged => Self::KeyChanged,
            rem::RemoteError::Refused => Self::Refused,
        }
    }
}

#[derive(uniffi::Record)]
pub struct RemoteHeaderFile {
    pub bytes: Vec<u8>,
    pub version: String,
    pub conflicts: Vec<Vec<u8>>,
}

#[derive(uniffi::Record)]
pub struct RemoteObjectInfo {
    pub id: String,
    pub size: u64,
    pub modified_ms: u64,
}

#[derive(uniffi::Enum)]
pub enum PutHeaderResult {
    Done { version: String },
    Stale,
}

/// File operations on the remote, without keys and without logic (sync.md §3).
#[uniffi::export(with_foreign)]
pub trait RemoteStore: Send + Sync {
    fn account(&self) -> core::result::Result<Vec<u8>, RemoteStoreError>;
    fn header(&self) -> core::result::Result<Option<RemoteHeaderFile>, RemoteStoreError>;
    fn put_header(
        &self,
        bytes: Vec<u8>,
        expected: Option<String>,
    ) -> core::result::Result<PutHeaderResult, RemoteStoreError>;
    fn delete_header(&self) -> core::result::Result<(), RemoteStoreError>;
    fn list(&self) -> core::result::Result<Vec<RemoteObjectInfo>, RemoteStoreError>;
    /// Requests all these objects at once before they are downloaded one by one.
    fn prefetch(&self, ids: Vec<String>) -> core::result::Result<(), RemoteStoreError>;
    fn download(&self, id: String, dest: String) -> core::result::Result<(), RemoteStoreError>;
    fn upload(&self, id: String, src: String) -> core::result::Result<(), RemoteStoreError>;
    fn delete(&self, id: String) -> core::result::Result<(), RemoteStoreError>;
    fn marker(&self) -> core::result::Result<Option<Vec<u8>>, RemoteStoreError>;
    fn put_marker(&self, bytes: Vec<u8>) -> core::result::Result<(), RemoteStoreError>;
    fn clear(&self) -> core::result::Result<(), RemoteStoreError>;
    /// Makes uploads and deletes valid, for stores that collect them.
    fn flush(&self) -> core::result::Result<(), RemoteStoreError>;
    /// End of a pass. `QuotaExceeded`: files handed over earlier do not fit into the storage.
    fn finish(&self) -> core::result::Result<(), RemoteStoreError>;
    /// Before everything is uploaded again: a damaged store starts over.
    fn reset(&self) -> core::result::Result<(), RemoteStoreError>;
}

/// Adapts the foreign `RemoteStore` to the core trait.
struct Adapter(Arc<dyn RemoteStore>);

fn path_string(p: &Path) -> rem::RemoteResult<String> {
    p.to_str()
        .map(str::to_owned)
        .ok_or(rem::RemoteError::Failed)
}

impl rem::Remote for Adapter {
    fn account(&self) -> rem::RemoteResult<Vec<u8>> {
        Ok(self.0.account()?)
    }

    fn header(&self) -> rem::RemoteResult<Option<rem::RemoteHeader>> {
        Ok(self.0.header()?.map(|h| rem::RemoteHeader {
            bytes: h.bytes,
            version: h.version,
            conflicts: h.conflicts,
        }))
    }

    fn put_header(
        &self,
        bytes: &[u8],
        expected: Option<&str>,
    ) -> rem::RemoteResult<rem::PutHeader> {
        Ok(
            match self
                .0
                .put_header(bytes.to_vec(), expected.map(str::to_owned))?
            {
                PutHeaderResult::Done { version } => rem::PutHeader::Done { version },
                PutHeaderResult::Stale => rem::PutHeader::Stale,
            },
        )
    }

    fn delete_header(&self) -> rem::RemoteResult<()> {
        Ok(self.0.delete_header()?)
    }

    fn list(&self) -> rem::RemoteResult<Vec<rem::RemoteObject>> {
        Ok(self
            .0
            .list()?
            .into_iter()
            .map(|o| rem::RemoteObject {
                id: o.id,
                size: o.size,
                modified_ms: o.modified_ms,
            })
            .collect())
    }

    fn prefetch(&self, ids: &[String]) -> rem::RemoteResult<()> {
        Ok(self.0.prefetch(ids.to_vec())?)
    }

    fn download(&self, id: &str, dest: &Path) -> rem::RemoteResult<()> {
        Ok(self.0.download(id.to_owned(), path_string(dest)?)?)
    }

    fn upload(&self, id: &str, src: &Path) -> rem::RemoteResult<()> {
        Ok(self.0.upload(id.to_owned(), path_string(src)?)?)
    }

    fn delete(&self, id: &str) -> rem::RemoteResult<()> {
        Ok(self.0.delete(id.to_owned())?)
    }

    fn marker(&self) -> rem::RemoteResult<Option<Vec<u8>>> {
        Ok(self.0.marker()?)
    }

    fn put_marker(&self, bytes: &[u8]) -> rem::RemoteResult<()> {
        Ok(self.0.put_marker(bytes.to_vec())?)
    }

    fn clear(&self) -> rem::RemoteResult<()> {
        Ok(self.0.clear()?)
    }

    fn flush(&self) -> rem::RemoteResult<()> {
        Ok(self.0.flush()?)
    }

    fn finish(&self) -> rem::RemoteResult<()> {
        Ok(self.0.finish()?)
    }

    fn reset(&self) -> rem::RemoteResult<()> {
        Ok(self.0.reset()?)
    }
}

/// Why Link is paused (sync.md §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LinkPause {
    Unavailable,
    AccountChanged,
    QuotaExceeded,
    DataMissing,
    Replaced,
    EndedElsewhere,
    Busy,
    /// Own server: the link key was changed on another device.
    KeyChanged,
    /// Own server: this device was removed there.
    Revoked,
    /// No room on this device for what the storage holds.
    DeviceFull,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LinkStatus {
    Off,
    Active,
    Paused { reason: LinkPause },
    Joining,
}

impl From<lst::Status> for LinkStatus {
    fn from(s: lst::Status) -> Self {
        match s {
            lst::Status::Off => Self::Off,
            lst::Status::Active => Self::Active,
            lst::Status::Joining => Self::Joining,
            lst::Status::Paused(p) => Self::Paused {
                reason: match p {
                    lst::Pause::Unavailable => LinkPause::Unavailable,
                    lst::Pause::AccountChanged => LinkPause::AccountChanged,
                    lst::Pause::QuotaExceeded => LinkPause::QuotaExceeded,
                    lst::Pause::DataMissing => LinkPause::DataMissing,
                    lst::Pause::Replaced => LinkPause::Replaced,
                    lst::Pause::EndedElsewhere => LinkPause::EndedElsewhere,
                    lst::Pause::Busy => LinkPause::Busy,
                    lst::Pause::KeyChanged => LinkPause::KeyChanged,
                    lst::Pause::Revoked => LinkPause::Revoked,
                    lst::Pause::DeviceFull => LinkPause::DeviceFull,
                },
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LinkNotice {
    PasswordChangedElsewhere,
    RecoveryKeyLost,
    VaultDeleted,
    EndedElsewhere,
    /// The duress password was entered on another device; the core has destroyed the vault here.
    Purged,
}

impl From<eng::LinkNotice> for LinkNotice {
    fn from(n: eng::LinkNotice) -> Self {
        match n {
            eng::LinkNotice::PasswordChangedElsewhere => Self::PasswordChangedElsewhere,
            eng::LinkNotice::RecoveryKeyLost => Self::RecoveryKeyLost,
            eng::LinkNotice::VaultDeleted => Self::VaultDeleted,
            eng::LinkNotice::EndedElsewhere => Self::EndedElsewhere,
            eng::LinkNotice::Purged => Self::Purged,
        }
    }
}

#[derive(uniffi::Record)]
pub struct LinkReport {
    pub status: LinkStatus,
    /// Whole pool, 0..=100.
    pub percent: u8,
    pub notices: Vec<LinkNotice>,
    /// The open vault's index changed; reload the library.
    pub changed: bool,
    /// A header conflict waits for the vault that can resolve it.
    pub conflict: bool,
}

#[derive(uniffi::Record)]
pub struct CloudFile {
    pub id: String,
    pub size: u64,
}

#[derive(uniffi::Record)]
pub struct LinkDeviceInfo {
    pub model: String,
    /// The name the user gave the device, if the platform handed it out.
    pub name: Option<String>,
    pub last_active_ms: u64,
    pub this_device: bool,
}

/// Hands the 32-byte per-device keychain key to the core (crypto §6.8.3). Call once at launch,
/// before Link or an unlock; without it the link state reads as off.
#[uniffi::export]
pub fn link_set_device_key(key: Vec<u8>) -> Result<()> {
    let key = zeroize::Zeroizing::new(key);
    let bytes: [u8; 32] = key
        .as_slice()
        .try_into()
        .map_err(|_| crate::ZeError::InvalidInput)?;
    lst::set_device_key(bytes);
    Ok(())
}

/// The order of an entered duress password that still has to reach the storage of the destroyed
/// vault (crypto §7.1).
#[uniffi::export]
pub fn link_pending_purge(root: String) -> Option<Vec<u8>> {
    zeroenclave_core::link::purge::pending(&path(&root).ok()?)
}

/// The order has arrived.
#[uniffi::export]
pub fn link_purge_delivered(root: String) -> Result<()> {
    Ok(zeroenclave_core::link::purge::delivered(&path(&root)?)?)
}

/// Destroys the vault in a file storage (iCloud) and leaves the order for the other devices.
#[uniffi::export]
pub fn link_purge(
    remote: Arc<dyn RemoteStore>,
    order: Vec<u8>,
) -> core::result::Result<(), RemoteStoreError> {
    Ok(rem::Remote::purge(&Adapter(remote), &order)?)
}

/// Whole-pool percentage while a pass moves objects.
#[uniffi::export(callback_interface)]
pub trait LinkProgress: Send + Sync {
    fn progress(&self, percent: u8);
}

#[derive(uniffi::Object)]
pub struct LinkEngine {
    engine: eng::Engine,
}

#[uniffi::export]
impl LinkEngine {
    /// `root` is the vault root; `model` is `iPhone`, `iPad` or `Mac`; `name` the
    /// user-assigned device name, nil when the platform does not hand it out.
    #[uniffi::constructor]
    pub fn new(
        root: String,
        remote: Arc<dyn RemoteStore>,
        model: String,
        name: Option<String>,
    ) -> Result<Arc<Self>> {
        let root = path(&root)?;
        let remote: Arc<dyn rem::Remote> = Arc::new(Adapter(remote));
        Ok(Arc::new(Self {
            engine: eng::Engine::new(root, remote, &model, name.as_deref()),
        }))
    }

    pub fn status(&self) -> LinkStatus {
        self.engine.status().into()
    }

    /// True if the remote holds a vault this device can join.
    pub fn remote_has_vault(&self) -> Result<bool> {
        Ok(self.engine.remote_has_vault()?)
    }

    /// True if the remote holds this device's vault (reconnect without a choice).
    pub fn remote_matches_local(&self) -> Result<bool> {
        Ok(self.engine.remote_matches_local()?)
    }

    /// From the open main vault; `replace` clears a remote that holds another vault.
    pub fn enable(&self, vault: Arc<VaultHandle>, replace: bool) -> Result<()> {
        Ok(self.engine.enable(&vault.vault, replace)?)
    }

    /// New device without a vault: takes the remote header; unlock as usual afterwards.
    pub fn join(&self) -> Result<()> {
        Ok(self.engine.join()?)
    }

    /// One sync pass; pass the open vault, if any. `progress` gets the percentage live.
    pub fn sync(
        &self,
        vault: Option<Arc<VaultHandle>>,
        now_ms: u64,
        progress: Option<Box<dyn LinkProgress>>,
    ) -> Result<LinkReport> {
        let report = |p: u8| {
            if let Some(cb) = &progress {
                cb.progress(p);
            }
        };
        let r = self.engine.sync_with_progress(
            vault.as_ref().map(|v| v.vault.as_ref()),
            now_ms,
            &report,
        )?;
        Ok(LinkReport {
            status: r.status.into(),
            percent: r.percent,
            notices: r.notices.into_iter().map(LinkNotice::from).collect(),
            changed: r.changed,
            conflict: r.conflict,
        })
    }

    /// `everywhere` needs the open main vault and deletes the remote copy.
    pub fn disable(
        &self,
        vault: Option<Arc<VaultHandle>>,
        everywhere: bool,
        now_ms: u64,
    ) -> Result<()> {
        Ok(self
            .engine
            .disable(vault.as_ref().map(|v| v.vault.as_ref()), everywhere, now_ms)?)
    }

    /// False after a switch of the storage that was cut off: Link still belongs to the other one.
    pub fn is_for_this_storage(&self) -> bool {
        self.engine.is_for_this_remote()
    }

    /// After a switch: deletes this vault from the former storage, which this engine was made
    /// with. Never touches another vault or the storage in use.
    pub fn remove_from_storage(&self, vault: Arc<VaultHandle>, now_ms: u64) -> Result<()> {
        Ok(self.engine.remove_remote(&vault.vault, now_ms)?)
    }

    /// Loads one object at once (a photo being opened); true if it is on the device now.
    pub fn fetch(&self, object_id: String) -> Result<bool> {
        Ok(self.engine.fetch(&object_id)?)
    }

    /// After "data missing": upload everything again with the next pass.
    pub fn upload_again(&self) -> Result<()> {
        Ok(self.engine.upload_again()?)
    }

    /// The open vault's files in the remote; nothing of other vaults.
    /// Objects on this device that iCloud does not hold yet; fails if iCloud cannot be listed.
    pub fn local_only_count(&self) -> Result<u64> {
        Ok(self.engine.local_only_count()?)
    }

    pub fn cloud_files(&self, vault: Arc<VaultHandle>) -> Result<Vec<CloudFile>> {
        Ok(self
            .engine
            .cloud_files(&vault.vault)?
            .into_iter()
            .map(|f| CloudFile {
                id: f.id,
                size: f.size,
            })
            .collect())
    }

    /// Devices in the open vault's journal; device ids stay in the core.
    pub fn devices(&self, vault: Arc<VaultHandle>) -> Result<Vec<LinkDeviceInfo>> {
        Ok(vault
            .vault
            .link_devices()?
            .into_iter()
            .map(|d| LinkDeviceInfo {
                model: d.model,
                name: d.name,
                last_active_ms: d.last_active_ms,
                this_device: d.this_device,
            })
            .collect())
    }
}

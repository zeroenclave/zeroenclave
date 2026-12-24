//! The sync pass (sync.md §5) and the Link lifecycle (§8).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::header::VaultHeader;
use crate::link::merge::{self, Notice};
use crate::link::purge;
use crate::link::remote::{PutHeader, Remote, RemoteError};
use crate::link::state::{self, LinkState, Pause, Status};
use crate::link::validate;
use crate::store::{hex_id, parse_id, Store};
use crate::vault::Vault;

const HOUR_MS: u64 = 60 * 60 * 1000;
const DAY_MS: u64 = 24 * HOUR_MS;
/// Missing remotely this long before an owned object is uploaded again (sync.md §6.2).
const HEAL_AFTER_MS: u64 = HOUR_MS;
/// Age after which unreferenced own blobs are garbage (sync.md §6.2).
const ORPHAN_AGE_MS: u64 = 30 * DAY_MS;
/// Age after which objects of deleted Inner Enclaves are garbage for the main vault.
const FOREIGN_AGE_MS: u64 = DAY_MS;
/// A rejected download is not retried for this long (sync.md §5.1).
const REJECT_FOR_MS: u64 = DAY_MS;
/// Header writes that found a newer remote before the pass gives up.
const HEADER_TRIES: usize = 3;

/// Something the UI should tell the user once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LinkNotice {
    PasswordChangedElsewhere,
    RecoveryKeyLost,
    VaultDeleted,
    EndedElsewhere,
    /// The duress password was entered on another device: there is no vault here any more.
    Purged,
}

impl From<Notice> for LinkNotice {
    fn from(n: Notice) -> Self {
        match n {
            Notice::PasswordChangedElsewhere => Self::PasswordChangedElsewhere,
            Notice::RecoveryKeyLost => Self::RecoveryKeyLost,
            Notice::VaultDeleted => Self::VaultDeleted,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub status: Status,
    /// Whole pool, bytes present on both sides (sync.md §5.2).
    pub percent: u8,
    pub notices: Vec<LinkNotice>,
    /// The open vault's index changed; the UI reloads.
    pub changed: bool,
    /// A header conflict waits for the vault that can resolve it.
    pub conflict: bool,
}

impl Report {
    fn of(status: Status) -> Self {
        Self {
            status,
            percent: 0,
            notices: Vec::new(),
            changed: false,
            conflict: false,
        }
    }
}

/// An object of the open vault in the remote (for "What the cloud sees").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudFile {
    pub id: String,
    pub size: u64,
}

pub struct Engine {
    store: Store,
    remote: Arc<dyn Remote>,
    model: String,
    name: Option<String>,
    busy: Mutex<()>,
    rejected: Mutex<BTreeMap<[u8; 16], u64>>,
}

fn remote_err(e: RemoteError) -> Error {
    match e {
        RemoteError::Unavailable => Error::RemoteUnavailable,
        RemoteError::QuotaExceeded => Error::RemoteQuota,
        RemoteError::DeviceFull => Error::DeviceFull,
        RemoteError::NotFound => Error::NotFound,
        RemoteError::Failed | RemoteError::Damaged => Error::RemoteFailed,
        RemoteError::Busy => Error::LinkBusy,
        RemoteError::KeyChanged | RemoteError::Refused => Error::RemoteUnavailable,
    }
}

fn account_hash(a: &[u8]) -> [u8; 32] {
    Sha256::digest(a).into()
}

fn age_ms(path: &Path, now_ms: u64) -> u64 {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|m| m.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map_or(0, |d| now_ms.saturating_sub(d.as_millis() as u64))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Remote objects by id: `(size, modified_ms)`.
type Listing = BTreeMap<[u8; 16], (u64, u64)>;

enum Stop {
    Pause(Pause),
    /// Another device ordered the purge.
    Purge,
    Fail(Error),
}

impl From<RemoteError> for Stop {
    fn from(e: RemoteError) -> Self {
        match e {
            RemoteError::Unavailable => Stop::Pause(Pause::Unavailable),
            RemoteError::QuotaExceeded => Stop::Pause(Pause::QuotaExceeded),
            RemoteError::DeviceFull => Stop::Pause(Pause::DeviceFull),
            RemoteError::Busy => Stop::Pause(Pause::Busy),
            RemoteError::Damaged => Stop::Pause(Pause::DataMissing),
            RemoteError::KeyChanged => Stop::Pause(Pause::KeyChanged),
            RemoteError::Refused => Stop::Pause(Pause::Revoked),
            e => Stop::Fail(remote_err(e)),
        }
    }
}

impl From<Error> for Stop {
    fn from(e: Error) -> Self {
        Stop::Fail(e)
    }
}

impl Engine {
    /// `model` is this device's model for the device list (`iPhone`, `iPad`, `Mac`); `name` the
    /// name the user gave it, if the platform hands it out.
    pub fn new(
        root: impl Into<std::path::PathBuf>,
        remote: Arc<dyn Remote>,
        model: &str,
        name: Option<&str>,
    ) -> Self {
        Self {
            store: Store::new(root),
            remote,
            model: model.to_owned(),
            name: name.map(str::to_owned),
            busy: Mutex::new(()),
            rejected: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn status(&self) -> Status {
        state::read(&self.store).map_or(Status::Off, |s| s.status)
    }

    fn local_header(&self) -> Result<Vec<u8>> {
        match std::fs::read(self.store.header_path()) {
            Ok(b) => Ok(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Error::NotAVault),
            Err(_) => Err(Error::Io),
        }
    }

    fn write_local_header(&self, bytes: &[u8]) -> Result<()> {
        self.store.write_atomic(&self.store.header_path(), |f| {
            std::io::Write::write_all(f, bytes).map_err(|_| Error::Io)
        })
    }

    /// True if the remote holds a vault that a new device can join (sync.md §8.3).
    pub fn remote_has_vault(&self) -> Result<bool> {
        if self.remote.marker().map_err(remote_err)?.is_some() {
            return Ok(false);
        }
        Ok(self.remote.header().map_err(remote_err)?.is_some())
    }

    /// True if the remote holds this device's vault (same file set), e.g. after a restore
    /// from a device backup: turning Link on then only reconnects (sync.md §8.1).
    pub fn remote_matches_local(&self) -> Result<bool> {
        let Ok(local) = self.local_header() else {
            return Ok(false);
        };
        if self.remote.marker().map_err(remote_err)?.is_some() {
            return Ok(false);
        }
        Ok(self
            .remote
            .header()
            .map_err(remote_err)?
            .is_some_and(|h| merge::same_vault(&local, &h.bytes)))
    }

    /// Objects on this device that the remote does not hold: changes that only exist here.
    /// Fails if the remote cannot be listed, so "nothing local only" is never assumed.
    pub fn local_only_count(&self) -> Result<u64> {
        let remote: BTreeSet<[u8; 16]> = self
            .remote
            .list()
            .map_err(remote_err)?
            .into_iter()
            .filter_map(|o| parse_id(&o.id))
            .collect();
        Ok(self
            .store
            .list_objects()?
            .into_iter()
            .filter(|x| !remote.contains(x))
            .count() as u64)
    }

    /// Turns Link on from the open main vault (sync.md §8.1). With `replace`, a remote that
    /// holds another vault is cleared first; without it that fails with `RemoteOccupied`.
    pub fn enable(&self, vault: &Vault, replace: bool) -> Result<()> {
        let _busy = lock(&self.busy);
        if !vault.is_main_vault() {
            return Err(Error::MainVaultOnly);
        }
        let local = vault.link_header()?;
        if local.len() != merge::HEADER_LEN {
            return Err(Error::HeaderFormat);
        }
        let account = self.remote.account().map_err(remote_err)?;
        if self.remote.marker().map_err(remote_err)?.is_some() {
            // Turned off everywhere earlier: start from an empty remote.
            self.remote.clear().map_err(remote_err)?;
        }
        let base_header = match self.remote.header().map_err(remote_err)? {
            Some(h) if merge::same_vault(&local, &h.bytes) => None,
            Some(_) if !replace => return Err(Error::RemoteOccupied),
            other => {
                let expected = match other {
                    Some(_) => {
                        self.remote.clear().map_err(remote_err)?;
                        None
                    }
                    None => None,
                };
                match self
                    .remote
                    .put_header(&local, expected)
                    .map_err(remote_err)?
                {
                    PutHeader::Done { .. } => Some(local.clone()),
                    PutHeader::Stale => return Err(Error::LinkBusy),
                }
            }
        };
        let mut s = LinkState::new(Status::Active, account_hash(&account), vault.vault_id()?);
        s.base_header = base_header;
        s.purge = Some(vault.link_purge_key()?);
        let _g = state::file_lock();
        state::write(&self.store, &s)
    }

    /// New device without a vault (sync.md §8.3): takes the remote header as the local one.
    /// The user then unlocks as usual and the first pass loads the vault.
    pub fn join(&self) -> Result<()> {
        let _busy = lock(&self.busy);
        if self.store.header_path().exists() {
            return Err(Error::Exists);
        }
        let account = self.remote.account().map_err(remote_err)?;
        if self.remote.marker().map_err(remote_err)?.is_some() {
            return Err(Error::RemoteEmpty);
        }
        let h = self
            .remote
            .header()
            .map_err(remote_err)?
            .ok_or(Error::RemoteEmpty)?;
        let parsed = VaultHeader::parse(&h.bytes)?;
        if h.bytes.len() != merge::HEADER_LEN {
            return Err(Error::HeaderFormat);
        }
        std::fs::create_dir_all(self.store.local_dir()).map_err(|_| Error::Io)?;
        self.write_local_header(&h.bytes)?;
        let mut s = LinkState::new(Status::Joining, account_hash(&account), *parsed.vault_id());
        s.base_header = Some(h.bytes);
        let _g = state::file_lock();
        state::write(&self.store, &s)
    }

    /// Turns Link off (sync.md §8.2). `everywhere` needs the open main vault: it leaves the
    /// end marker and deletes the remote copy. The local vault is never touched.
    pub fn disable(&self, vault: Option<&Vault>, everywhere: bool, now_ms: u64) -> Result<()> {
        let _busy = lock(&self.busy);
        if everywhere {
            let v = vault.ok_or(Error::MainVaultOnly)?;
            self.empty_remote(v, now_ms)?;
        }
        let _g = state::file_lock();
        state::remove(&self.store)?;
        let _ = std::fs::remove_dir_all(state::staging(&self.store));
        Ok(())
    }

    fn empty_remote(&self, vault: &Vault, now_ms: u64) -> Result<()> {
        let marker = vault.link_marker(now_ms)?;
        self.remote.put_marker(&marker).map_err(remote_err)?;
        // Names that are no object id are left alone, so turning off always goes through.
        for o in self.remote.list().map_err(remote_err)? {
            if parse_id(&o.id).is_none() {
                continue;
            }
            match self.remote.delete(&o.id) {
                Ok(()) | Err(RemoteError::NotFound) => {}
                Err(e) => return Err(remote_err(e)),
            }
        }
        self.remote.flush().map_err(remote_err)?;
        self.remote.delete_header().map_err(remote_err)
    }

    /// True if Link was turned on with this remote. After a switch of the storage that was cut
    /// off, the state still belongs to the other one.
    pub fn is_for_this_remote(&self) -> bool {
        let account = self.remote.account().map(|a| account_hash(&a));
        state::read(&self.store).is_some_and(|s| account == Ok(s.account))
    }

    /// After a switch of the storage: deletes this vault from the former one, which `self` was
    /// made with. Other devices there see that Link was turned off. Never touches another vault.
    pub fn remove_remote(&self, vault: &Vault, now_ms: u64) -> Result<()> {
        let _busy = lock(&self.busy);
        if self.is_for_this_remote() {
            return Err(Error::InvalidInput);
        }
        let local = vault.link_header()?;
        match self.remote.header().map_err(remote_err)? {
            Some(h) if !merge::same_vault(&local, &h.bytes) => Err(Error::RemoteOccupied),
            None if self.remote.list().map_err(remote_err)?.is_empty() => Ok(()),
            _ => self.empty_remote(vault, now_ms),
        }
    }

    /// "Upload again" after `DataMissing` (sync.md §7): forgets what the remote had, so the
    /// next pass uploads the local header and every local object.
    pub fn upload_again(&self) -> Result<()> {
        let _busy = lock(&self.busy);
        let _g = state::file_lock();
        let mut s = state::read(&self.store).ok_or(Error::LinkOff)?;
        if s.status == Status::Paused(Pause::DataMissing) {
            self.remote.reset().map_err(remote_err)?;
        }
        // The remote header as base: every local unit that differs counts as a local change.
        let local = self.local_header()?;
        s.base_header = match self.remote.header().map_err(remote_err)? {
            Some(h) if merge::same_vault(&local, &h.bytes) => Some(h.bytes),
            _ => None,
        };
        s.base.clear();
        s.miss.clear();
        s.cand = None;
        s.status = Status::Active;
        state::write(&self.store, &s)
    }

    /// Loads one object at once, ahead of the pass order (a photo the user opens). Validated
    /// like every download; true if it is on the device afterwards. Runs beside a pass.
    pub fn fetch(&self, id: &str) -> Result<bool> {
        let oid = parse_id(id).ok_or(Error::InvalidInput)?;
        let dest = self.store.object_path(&oid);
        if dest.exists() {
            return Ok(true);
        }
        let st = state::read(&self.store).ok_or(Error::LinkOff)?;
        let dir = state::staging(&self.store).join("fetch");
        std::fs::create_dir_all(&dir).map_err(|_| Error::Io)?;
        let tmp = dir.join(hex_id(&oid));
        match self.remote.download(id, &tmp) {
            Ok(()) => {}
            Err(RemoteError::NotFound) => return Ok(false),
            Err(e) => return Err(remote_err(e)),
        }
        if validate::check(&tmp, &st.vault_id, &oid).is_none() {
            let _ = std::fs::remove_file(&tmp);
            return Ok(false);
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|_| Error::Io)?;
        }
        if dest.exists() {
            let _ = std::fs::remove_file(&tmp);
        } else {
            std::fs::rename(&tmp, &dest).map_err(|_| Error::Io)?;
        }
        Ok(true)
    }

    /// The open vault's objects in the remote: ids and sizes, nothing of other vaults.
    pub fn cloud_files(&self, vault: &Vault) -> Result<Vec<CloudFile>> {
        let view = vault.link_view()?;
        let mut out: Vec<CloudFile> = self
            .remote
            .list()
            .map_err(remote_err)?
            .into_iter()
            .filter(|o| parse_id(&o.id).is_some_and(|id| view.keep.contains(&id)))
            .map(|o| CloudFile {
                id: o.id,
                size: o.size,
            })
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    /// One sync pass (sync.md §5). `vault` is the open vault, if any; passes run one at a
    /// time. Remote errors that only interrupt the pass are returned as errors; lasting ones
    /// become a pause in the report.
    pub fn sync(&self, vault: Option<&Vault>, now_ms: u64) -> Result<Report> {
        self.sync_with_progress(vault, now_ms, &|_| {})
    }

    /// `sync` that reports the whole-pool percentage while objects move (sync.md §5.2).
    pub fn sync_with_progress(
        &self,
        vault: Option<&Vault>,
        now_ms: u64,
        progress: &dyn Fn(u8),
    ) -> Result<Report> {
        let _busy = lock(&self.busy);
        let Some(mut st) = state::read(&self.store) else {
            return Ok(Report::of(Status::Off));
        };
        if st.status == Status::Off {
            return Ok(Report::of(Status::Off));
        }
        let local = self.local_header()?;
        if local.len() != merge::HEADER_LEN || local[8..24] != st.vault_id {
            // The local vault was replaced (backup with another vault): Link is off here.
            let _g = state::file_lock();
            state::remove(&self.store)?;
            return Ok(Report::of(Status::Off));
        }
        let mut report = Report::of(st.status);
        let delq_before = st.delq.clone();
        let outcome = self.pass(&mut st, vault, now_ms, &mut report, progress);
        let result = match outcome {
            Ok(()) => Ok(()),
            Err(Stop::Pause(p)) => {
                st.status = Status::Paused(p);
                Ok(())
            }
            Err(Stop::Fail(e)) => Err(e),
            Err(Stop::Purge) => {
                self.destroy(vault)?;
                report = Report::of(Status::Off);
                report.notices.push(LinkNotice::Purged);
                return Ok(report);
            }
        };
        // Save even after a failure: progress of the pass is kept (every step is idempotent).
        {
            let _g = state::file_lock();
            if let Some(disk) = state::read(&self.store) {
                // Ids enqueued by the vault while the pass ran.
                let done: BTreeSet<_> = delq_before.difference(&st.delq).copied().collect();
                st.delq.extend(disk.delq.difference(&done).copied());
                if disk.status == Status::Off {
                    return result.map(|()| Report::of(Status::Off));
                }
            } else {
                // Turned off while the pass ran.
                return result.map(|()| Report::of(Status::Off));
            }
            state::write(&self.store, &st)?;
        }
        result?;
        report.status = st.status;
        Ok(report)
    }

    /// The vault was purged on another device (crypto §7.1): like the duress password here, but
    /// no new vault takes its place.
    fn destroy(&self, vault: Option<&Vault>) -> Result<()> {
        if let Some(v) = vault {
            v.lock();
        }
        let _g = state::file_lock();
        let _ = std::fs::remove_dir_all(state::staging(&self.store));
        crate::vault::shred(&self.store)
    }

    /// True if `marker` is a valid purge order for this vault.
    fn orders_purge(st: &LinkState, main: Option<&Vault>, marker: &[u8]) -> bool {
        let key = st
            .purge
            .or_else(|| main.and_then(|v| v.link_purge_key().ok()));
        key.is_some_and(|k| purge::verify(marker, &k, &st.vault_id))
    }

    fn pass(
        &self,
        st: &mut LinkState,
        vault: Option<&Vault>,
        now_ms: u64,
        report: &mut Report,
        progress: &dyn Fn(u8),
    ) -> core::result::Result<(), Stop> {
        // 1. Account.
        let account = self.remote.account()?;
        if account_hash(&account) != st.account {
            return Err(Stop::Pause(Pause::AccountChanged));
        }
        let main = vault.filter(|v| v.is_main_vault());
        if let Some(v) = main {
            st.purge = Some(v.link_purge_key()?);
        }
        match st.status {
            Status::Paused(Pause::DataMissing) | Status::Paused(Pause::Replaced) => {
                // After a purge the files can be gone before the order is here.
                return match self.remote.marker() {
                    Ok(Some(m)) if Self::orders_purge(st, main, &m) => Err(Stop::Purge),
                    _ => Ok(()),
                };
            }
            Status::Paused(_) => st.status = Status::Active,
            _ => {}
        }
        // 2. Marker.
        if let Some(m) = self.remote.marker()? {
            if Self::orders_purge(st, main, &m) {
                return Err(Stop::Purge);
            }
            match main {
                Some(v) if v.link_check_marker(&m)? => {
                    st.status = Status::Off;
                    report.notices.push(LinkNotice::EndedElsewhere);
                    return Ok(());
                }
                Some(_) => {}
                None => return Err(Stop::Pause(Pause::EndedElsewhere)),
            }
        }

        // 3. Header.
        let mut vault = vault;
        let mut tries = 0;
        loop {
            tries += 1;
            let local = self.local_header()?;
            let Some(rh) = self.remote.header()? else {
                if st.base_header.is_some() || !st.base.is_empty() {
                    return Err(Stop::Pause(Pause::DataMissing));
                }
                if st.status == Status::Joining {
                    return Err(Stop::Pause(Pause::DataMissing));
                }
                match self.remote.put_header(&local, None)? {
                    PutHeader::Done { .. } => {
                        st.base_header = Some(local);
                        break;
                    }
                    PutHeader::Stale if tries < HEADER_TRIES => continue,
                    PutHeader::Stale => return Err(Stop::Pause(Pause::Busy)),
                }
            };
            if !merge::same_vault(&local, &rh.bytes) {
                return Err(Stop::Pause(Pause::Replaced));
            }
            let mut remotes: Vec<&[u8]> = vec![&rh.bytes];
            remotes.extend(rh.conflicts.iter().map(Vec::as_slice));
            let base = st.base_header.clone();
            let m = match vault {
                Some(v) => v.link_merge(base.as_deref(), &remotes, &mut st.hist)?,
                None => {
                    let m = merge::merge(&local, base.as_deref(), &remotes, &mut st.hist, None)?;
                    if m.header != local {
                        self.write_local_header(&m.header)?;
                    }
                    m
                }
            };
            report
                .notices
                .extend(m.notices.iter().map(|n| LinkNotice::from(*n)));
            if m.own_lost {
                vault = None;
            }
            if !m.conflicts.is_empty() {
                st.cand = Some(rh.bytes.clone());
                st.base_header = Some(m.base);
                report.conflict = true;
                break;
            }
            // Held units: the lock screen tries the remote header; a key adopts them later.
            st.cand = (!m.held.is_empty()).then(|| rh.bytes.clone());
            if m.upload == rh.bytes && rh.conflicts.is_empty() {
                st.base_header = Some(m.base);
                break;
            }
            // A joining device never uploads its header before the first keyed pass.
            if st.status == Status::Joining && vault.is_none() {
                st.base_header = Some(m.base);
                break;
            }
            match self.remote.put_header(&m.upload, Some(&rh.version))? {
                PutHeader::Done { .. } => {
                    st.base_header = Some(if m.held.is_empty() { m.upload } else { m.base });
                    break;
                }
                PutHeader::Stale if tries < HEADER_TRIES => continue,
                PutHeader::Stale => return Err(Stop::Pause(Pause::Busy)),
            }
        }
        if st.status == Status::Joining && vault.is_some() {
            st.status = Status::Active;
        }

        // 4. Listing.
        let mut remote: Listing = BTreeMap::new();
        for o in self.remote.list()? {
            if let Some(id) = parse_id(&o.id) {
                remote.insert(id, (o.size, o.modified_ms));
            }
        }
        let mut local: BTreeSet<[u8; 16]> = self.store.list_objects()?.into_iter().collect();
        if !st.base.is_empty() && st.base.iter().all(|x| !remote.contains_key(x)) {
            return Err(Stop::Pause(Pause::DataMissing));
        }

        // 5. Download, smallest first.
        let staging = state::staging(&self.store);
        // Leftovers of interrupted passes; `fetch/` belongs to a priority download.
        for entry in std::fs::read_dir(&staging).into_iter().flatten().flatten() {
            if entry.file_name() != "fetch" {
                let _ = std::fs::remove_file(entry.path());
            }
        }
        std::fs::create_dir_all(&staging).map_err(|_| Error::Io)?;
        let mut want: Vec<([u8; 16], u64)> = remote
            .iter()
            .filter(|(id, _)| !local.contains(*id) && !st.delq.contains(*id))
            .map(|(id, (size, _))| (*id, *size))
            .collect();
        want.sort_by_key(|(id, size)| (*size, *id));
        let fresh = st.base.is_empty();
        let mut meter = Meter::new(Tally::new(&self.store, &local, &remote, fresh), progress);
        // Ends the downloads only: what was deleted elsewhere still makes room here.
        let mut device_full = false;
        if !want.is_empty() {
            let ids: Vec<String> = want.iter().map(|(id, _)| hex_id(id)).collect();
            // Best effort: the downloads below work without it, only slower.
            let _ = self.remote.prefetch(&ids);
        }
        {
            let mut rejected = lock(&self.rejected);
            rejected.retain(|_, until| *until > now_ms);
            for (id, _) in want {
                if rejected.contains_key(&id) {
                    continue;
                }
                let tmp = staging.join(hex_id(&id));
                match self.remote.download(&hex_id(&id), &tmp) {
                    Ok(()) => {}
                    Err(RemoteError::NotFound) => {
                        remote.remove(&id);
                        continue;
                    }
                    Err(RemoteError::Failed) => continue,
                    Err(RemoteError::DeviceFull) => {
                        // Smallest first: the others do not fit either.
                        let _ = std::fs::remove_file(&tmp);
                        device_full = true;
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
                if validate::check(&tmp, &st.vault_id, &id).is_none() {
                    let _ = std::fs::remove_file(&tmp);
                    rejected.insert(id, now_ms + REJECT_FOR_MS);
                    continue;
                }
                let dest = self.store.object_path(&id);
                if let Some(dir) = dest.parent() {
                    std::fs::create_dir_all(dir).map_err(|_| Error::Io)?;
                }
                if dest.exists() {
                    let _ = std::fs::remove_file(&tmp);
                } else {
                    std::fs::rename(&tmp, &dest).map_err(|_| Error::Io)?;
                }
                local.insert(id);
                meter.add(remote.get(&id).map_or(0, |r| r.0));
            }
        }

        // 6. Reload and 7. delete and heal, with the vault's key.
        let mut heal = BTreeSet::new();
        if let Some(v) = vault {
            report.changed = v.link_reload()?;
            let _ = v.link_hello(&self.model, self.name.as_deref(), now_ms);
            let view = v.link_view()?;
            for x in local.clone() {
                let path = self.store.object_path(&x);
                let in_r = remote.get(&x);
                let in_b = st.base.contains(&x);
                let mut drop_local = |enqueue: bool, st: &mut LinkState| {
                    let _ = self.store.delete_object(&x);
                    local.remove(&x);
                    if enqueue {
                        st.delq.insert(x);
                    }
                };
                if view.gone.contains(&x) {
                    drop_local(in_r.is_some() || in_b, st);
                    continue;
                }
                match in_r {
                    None if in_b => {
                        if view.keep.contains(&x) {
                            let since = *st.miss.entry(x).or_insert(now_ms);
                            if now_ms.saturating_sub(since) >= HEAL_AFTER_MS {
                                heal.insert(x);
                            }
                        } else if view.orphan.contains(&x) && age_ms(&path, now_ms) > ORPHAN_AGE_MS
                            || view.main_all_free && view.foreign.contains(&x)
                        {
                            drop_local(false, st);
                        }
                    }
                    Some(&(_, modified)) => {
                        let remote_age = now_ms.saturating_sub(modified);
                        if view.orphan.contains(&x)
                            && remote_age > ORPHAN_AGE_MS
                            && age_ms(&path, now_ms) > ORPHAN_AGE_MS
                            || view.main_all_free
                                && view.foreign.contains(&x)
                                && remote_age > FOREIGN_AGE_MS
                        {
                            drop_local(true, st);
                        }
                    }
                    None => {}
                }
            }
        }
        st.miss
            .retain(|x, _| local.contains(x) && !remote.contains_key(x));

        // 8. Upload: blobs before segments, no segment after a failed blob.
        let mut blobs = Vec::new();
        let mut segments = Vec::new();
        for x in &local {
            let new = !remote.contains_key(x) && !st.base.contains(x);
            if (new || heal.contains(x)) && !st.delq.contains(x) {
                match validate::kind(&self.store.object_path(x)) {
                    Some(2) => segments.push(*x),
                    Some(_) => blobs.push(*x),
                    None => {}
                }
            }
        }
        let mut blob_failed = false;
        // Why nothing more could be uploaded.
        let mut full = None;
        for (list, is_seg) in [(blobs, false), (segments, true)] {
            if is_seg && (blob_failed || full.is_some()) {
                break;
            }
            for x in list {
                match self.remote.upload(&hex_id(&x), &self.store.object_path(&x)) {
                    Ok(()) => {
                        let size =
                            std::fs::metadata(self.store.object_path(&x)).map_or(0, |m| m.len());
                        remote.insert(x, (size, now_ms));
                        st.miss.remove(&x);
                        meter.add(size);
                    }
                    Err(RemoteError::QuotaExceeded) => {
                        full = Some(Pause::QuotaExceeded);
                        break;
                    }
                    Err(RemoteError::DeviceFull) => {
                        full = Some(Pause::DeviceFull);
                        break;
                    }
                    Err(RemoteError::Failed | RemoteError::NotFound) => blob_failed |= !is_seg,
                    Err(e) => return Err(e.into()),
                }
            }
        }
        // Only now is it in the remote for certain.
        match self.remote.flush() {
            Ok(()) => {}
            Err(e) => return Err(full.map_or_else(|| e.into(), Stop::Pause)),
        }

        // 9. Delete queue, once every new local segment is up.
        let segments_up = local.iter().all(|x| {
            st.base.contains(x)
                || remote.contains_key(x)
                || validate::kind(&self.store.object_path(x)) != Some(2)
        });
        if segments_up {
            let mut done = Vec::new();
            for x in &st.delq {
                match self.remote.delete(&hex_id(x)) {
                    Ok(()) | Err(RemoteError::NotFound) => done.push(*x),
                    Err(RemoteError::Failed) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            // Off the queue only when the remote has really done it.
            self.remote.flush()?;
            for x in done {
                st.delq.remove(&x);
                remote.remove(&x);
            }
        }
        // For the status page of an own server. iCloud says here that earlier uploads do not fit;
        // only now, so that the deletions above could make room.
        if self.remote.finish() == Err(RemoteError::QuotaExceeded) {
            full.get_or_insert(Pause::QuotaExceeded);
        }

        // 10. Base.
        let both: BTreeSet<_> = local
            .iter()
            .filter(|x| remote.contains_key(*x))
            .copied()
            .collect();
        let kept: BTreeSet<_> = st
            .base
            .iter()
            .filter(|x| local.contains(*x) || remote.contains_key(*x))
            .copied()
            .collect();
        st.base = both.union(&kept).copied().collect();
        st.last = now_ms;
        report.percent = Tally::new(&self.store, &local, &remote, st.base.is_empty()).percent();
        if device_full {
            full = Some(Pause::DeviceFull);
        }
        full.map_or(Ok(()), |p| Err(Stop::Pause(p)))
    }
}

/// Bytes and objects present on both sides against the union of both sides, whole pool.
#[derive(Clone, Copy)]
struct Tally {
    total: u64,
    done: u64,
    total_n: u64,
    done_n: u64,
    /// Nothing synced yet (fresh device): an empty listing means iCloud has not delivered it.
    fresh: bool,
}

impl Tally {
    fn new(store: &Store, local: &BTreeSet<[u8; 16]>, remote: &Listing, fresh: bool) -> Self {
        let size = |x: &[u8; 16]| {
            remote
                .get(x)
                .map(|r| r.0)
                .unwrap_or_else(|| std::fs::metadata(store.object_path(x)).map_or(0, |m| m.len()))
        };
        let union: BTreeSet<_> = local.iter().chain(remote.keys()).copied().collect();
        let both: Vec<_> = union
            .iter()
            .filter(|x| local.contains(*x) && remote.contains_key(*x))
            .collect();
        Self {
            total: union.iter().map(size).sum(),
            done: both.iter().map(|x| size(x)).sum(),
            total_n: union.len() as u64,
            done_n: both.len() as u64,
            fresh,
        }
    }

    fn add(&mut self, bytes: u64) {
        self.done = (self.done + bytes).min(self.total);
        self.done_n = (self.done_n + 1).min(self.total_n);
    }

    /// By bytes; by count when iCloud reports no sizes. A vault always has journal segments, so
    /// an empty pool on a fresh device is "not known yet", not "done".
    fn percent(&self) -> u8 {
        if self.total_n == 0 {
            return if self.fresh { 0 } else { 100 };
        }
        let (done, total) = if self.total == 0 {
            (self.done_n, self.total_n)
        } else {
            (self.done, self.total)
        };
        (done.saturating_mul(100) / total).min(100) as u8
    }
}

/// Live percentage during a pass.
struct Meter<'a> {
    tally: Tally,
    last: u8,
    report: &'a dyn Fn(u8),
}

impl<'a> Meter<'a> {
    fn new(tally: Tally, report: &'a dyn Fn(u8)) -> Self {
        let mut m = Self {
            tally,
            last: u8::MAX,
            report,
        };
        m.emit();
        m
    }

    fn add(&mut self, bytes: u64) {
        self.tally.add(bytes);
        self.emit();
    }

    fn emit(&mut self) {
        let p = self.tally.percent();
        if p != self.last {
            self.last = p;
            (self.report)(p);
        }
    }
}

#[cfg(test)]
mod tally_tests {
    use super::Tally;

    fn tally(total: u64, done: u64, total_n: u64, done_n: u64, fresh: bool) -> Tally {
        Tally {
            total,
            done,
            total_n,
            done_n,
            fresh,
        }
    }

    #[test]
    fn empty_pool_is_unknown_on_a_fresh_device_only() {
        assert_eq!(tally(0, 0, 0, 0, true).percent(), 0);
        assert_eq!(tally(0, 0, 0, 0, false).percent(), 100);
    }

    #[test]
    fn counts_by_bytes() {
        let mut t = tally(1000, 0, 4, 0, true);
        assert_eq!(t.percent(), 0);
        t.add(100);
        assert_eq!(t.percent(), 10);
        t.add(900);
        assert_eq!(t.percent(), 100);
        t.add(5);
        assert_eq!(t.percent(), 100);
    }

    #[test]
    fn counts_objects_when_no_sizes_are_known() {
        let mut t = tally(0, 0, 4, 0, true);
        assert_eq!(t.percent(), 0);
        t.add(0);
        assert_eq!(t.percent(), 25);
        t.add(0);
        t.add(0);
        t.add(0);
        assert_eq!(t.percent(), 100);
    }
}

//! Public vault API: lifecycle, import, delete and key management.
//!
//! The vault handle keeps its state behind a `Mutex<Option<Inner>>`; `lock()` drops
//! the inner state (and with it all keys) and every method fails with `Locked` afterwards.
//! Sessions, writers and readers hold a weak reference to that state and check it before
//! every operation; on `Locked` they drop their own key material.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::biometric::{self, Kind};
use crate::cbor::Value;
use crate::error::{Error, Result};
use crate::export::{self, ImportOutcome, ImportSecret};
use crate::header::{self, UnlockOutcome, VaultHeader, MAIN_SLOT};
use crate::intruder::{self, Attempt, Pending};
use crate::journal::{
    self as jrnl, clean_album_name, next_t, note_name, referenced_objects, scan_journal, sweep,
    write_segment, AlbumId, AlbumKind, Chains, DeviceId, ItemId, ItemKind, ItemMeta, Op, Owner,
    Segment, State, ALBUM_PIN_LEN, NOTE_MIME, TRASH_RETENTION_MS,
};
use crate::kdf::{album_pin_digest, derive_master_key, export_mac_key, KdfParams, PinSecret};
use crate::keys::{BioKey, VaultKey};
use crate::link::merge as link_merge;
use crate::link::ops as link_ops;
use crate::link::purge;
use crate::link::state as link_state;
use crate::local::{
    check_rollback, device_id, ensure_state_files, read_local_state, write_local_state,
    write_random_state, LocalState,
};
use crate::object::{self, open_object, write_object, ObjectKind, ObjectReader};
use crate::recovery::RecoveryKey;
use crate::rng::{self, OsRandom};
use crate::store::Store;

#[path = "vault_link.rs"]
mod vault_link;
pub use vault_link::{LinkDevice, LinkView};

/// Unreferenced objects younger than this survive the sweep (vault-format §5.4).
const SWEEP_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const CALIBRATION_MAX_T: u32 = 32;

pub type ObjectId = [u8; 16];

/// Encoded recovery key; shown once at setup.
pub type RecoveryKeyString = Zeroizing<String>;

/// Role of an object within an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ObjectRole {
    Original,
    ThumbSmall,
    ThumbLarge,
    PairedVideo,
}

impl ObjectRole {
    fn as_str(self) -> &'static str {
        match self {
            Self::Original => "original",
            Self::ThumbSmall => "thumb_small",
            Self::ThumbLarge => "thumb_large",
            Self::PairedVideo => "paired_video",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "original" => Some(Self::Original),
            "thumb_small" => Some(Self::ThumbSmall),
            "thumb_large" => Some(Self::ThumbLarge),
            "paired_video" => Some(Self::PairedVideo),
            _ => None,
        }
    }
}

/// A live item as shown to the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemSummary {
    pub id: ItemId,
    pub kind: ItemKind,
    pub meta: ItemMeta,
    pub objects: BTreeMap<ObjectRole, ObjectId>,
    /// Live albums containing the item, ordered by id (trashed items keep memberships).
    pub albums: Vec<AlbumId>,
    /// In at least one album that is not shown in All Photos; clients leave such items
    /// out of the All Photos grid (they stay visible inside their albums).
    pub hidden_in_all: bool,
}

/// A live album as shown to the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlbumSummary {
    pub id: AlbumId,
    pub name: String,
    pub item_count: u64,
    /// Newest member by capture (else import) time.
    pub cover_item: Option<ItemId>,
    /// A view-lock code is set.
    pub locked: bool,
    /// Items of this album appear in All Photos.
    pub show_in_all: bool,
    pub kind: AlbumKind,
    /// Effective parent folder; `None` at the top level.
    pub parent: Option<AlbumId>,
    /// Folders only: Unix ms when moved to the trash.
    pub trashed_at: Option<u64>,
}

/// Number of digits of an album view-lock code.
pub const ALBUM_CODE_LEN: usize = 4;

fn valid_album_code(code: &str) -> bool {
    code.len() == ALBUM_CODE_LEN && code.bytes().all(|b| b.is_ascii_digit())
}

/// Outcome of a password unlock.
pub enum UnlockResult {
    Open(Vault),
    /// Duress password entered: the old vault is destroyed, this one is fresh and empty.
    Duress(Vault),
    WrongPassword,
}

struct Inner {
    store: Store,
    vk: VaultKey,
    header: VaultHeader,
    /// Header slot of this vault: 0 main vault, 1 Inner Enclave (crypto §6.7).
    slot: u8,
    /// Object ids of the own journal segments.
    segments: BTreeSet<[u8; 16]>,
    /// Pool objects of other vaults (cache, vault-format §6.1).
    foreign: BTreeSet<[u8; 16]>,
    device: DeviceId,
    chains: Chains,
    state: State,
    read_only: bool,
    duress_enabled: bool,
    /// Sub vaults: restores the free-slot filler on deletion (crypto §6.7.1).
    free_seed: Option<Zeroizing<[u8; 32]>>,
    handles: Vec<OpenHandle>,
    /// Own segments that do not fit their chain yet (vault-format §9.3).
    pending: Vec<Segment>,
    /// Own blobs seen by a scan; the referenced ones are skipped by later scans.
    own_blobs: BTreeSet<[u8; 16]>,
}

/// Lock, erase and replace all drop `Inner`; open readers and writers lose their keys here.
impl Drop for Inner {
    fn drop(&mut self) {
        for h in &self.handles {
            h.revoke();
        }
    }
}

impl Inner {
    /// A folder and its subfolders (two levels, vault-format §5.2.1).
    fn folder_tree(&self, id: AlbumId) -> Vec<AlbumId> {
        std::iter::once(id)
            .chain(
                self.state
                    .albums()
                    .filter(|a| a.id != id && self.state.folder_parent(&a.id) == Some(id))
                    .map(|a| a.id),
            )
            .collect()
    }

    /// Documents in `folders` that went to the trash at `at`, i.e. together with the folder.
    fn trashed_with(&self, folders: &[AlbumId], at: u64) -> BTreeSet<ItemId> {
        folders
            .iter()
            .flat_map(|f| self.state.album_members(f).into_iter().flatten())
            .filter(|it| {
                self.state
                    .item(it)
                    .is_some_and(|x| x.meta.trashed == Some(at))
            })
            .copied()
            .collect()
    }

    fn track(&mut self, handle: OpenHandle) {
        self.handles.retain(OpenHandle::is_alive);
        self.handles.push(handle);
    }

    fn vault_id(&self) -> [u8; 16] {
        *self.header.vault_id()
    }

    /// `password` must open the on-disk header with the key of this open vault.
    /// Wrong and duress passwords both fail with `WrongPassword`.
    fn check_password(&self, password: &str) -> Result<()> {
        let on_disk = read_header(&self.store)?;
        match header::unlock(&on_disk, password)? {
            UnlockOutcome::Open(vk, _) if bool::from(vk.as_bytes().ct_eq(self.vk.as_bytes())) => {
                Ok(())
            }
            _ => Err(Error::WrongPassword),
        }
    }

    /// Fails with `MainVaultOnly` inside a sub vault.
    fn main_only(&self) -> Result<()> {
        if self.slot == MAIN_SLOT {
            Ok(())
        } else {
            Err(Error::MainVaultOnly)
        }
    }

    /// Commits one segment with `ops` to the own chain and updates the cached state.
    fn append(&mut self, ops: Vec<Op>) -> Result<()> {
        let chain = self.chains.entry(self.device).or_default();
        let seq = chain.len() as u64;
        let prev = chain.last().map_or([0; 32], |s| s.hash);
        let (hash, id) = write_segment(
            &self.store,
            &self.vk,
            *self.header.vault_id(),
            self.device,
            seq,
            prev,
            ops.clone(),
        )?;
        self.segments.insert(id);
        for op in &ops {
            self.state.apply(op);
        }
        chain.push(Segment {
            device: self.device,
            seq,
            prev,
            ops,
            hash,
        });
        self.persist_local();
        Ok(())
    }

    /// Commits the tombstones first, then deletes the referenced objects.
    fn delete_items(&mut self, ids: &[ItemId]) -> Result<()> {
        let ids: BTreeSet<_> = ids.iter().copied().collect();
        let mut objects = Vec::new();
        for id in &ids {
            let it = self.state.item(id).ok_or(Error::NotFound)?;
            objects.extend(it.objects.values().copied());
        }
        if ids.is_empty() {
            return Ok(());
        }
        let t = next_t(&self.state);
        let ops = (t..)
            .zip(&ids)
            .map(|(t, item)| Op::ItemDel { t, item: *item })
            .collect();
        self.append(ops)?;
        link_state::enqueue(&self.store, objects.iter().copied());
        for o in objects {
            // Best effort; leftovers are removed by the sweep.
            let _ = self.store.delete_object(&o);
        }
        Ok(())
    }

    /// The local state is a cache; the journal segment is the commit point.
    fn persist_local(&self) {
        let _ = self.try_persist_local();
    }

    fn try_persist_local(&self) -> Result<()> {
        let mut local = LocalState::build(&self.chains, self.state.clone());
        local.duress_enabled = self.duress_enabled;
        local.free_seed = self.free_seed.as_deref().copied();
        if self.slot == MAIN_SLOT {
            local.foreign = self.foreign.clone();
        } else {
            // A sub vault keeps no cache, so its state stays in the minimal size class
            // (vault-format §6.1).
            local.index = State::new();
        }
        write_local_state(&self.store, &self.vk, self.vault_id(), self.slot, &local)
    }

    /// Puts the purge order of the journal where the duress password finds it on this device.
    /// Best effort: without it the duress password still destroys the vault here.
    fn store_purge(&self) {
        if self.slot == MAIN_SLOT && !self.read_only {
            let facts = link_ops::Facts::from_chains(&self.chains);
            let id = self.vault_id();
            let _ = purge::store_sealed(&self.store, facts.purge.as_deref(), &self.vk, &id);
        }
    }

    /// Records the duress state in the encrypted local state. Best effort: the flag stays in
    /// memory and every later write of the state carries it.
    fn set_duress_flag(&mut self, enabled: bool) {
        self.duress_enabled = enabled;
        self.persist_local();
    }

    fn write_header(&mut self, h: VaultHeader) -> Result<()> {
        self.store.write_atomic(&self.store.header_path(), |f| {
            f.write_all(&h.to_bytes()).map_err(|_| Error::Io)
        })?;
        self.header = h;
        Ok(())
    }

    /// Takes the on-disk header if it still belongs to this vault: Enclave Link may have
    /// merged changes of other devices into it (sync.md §4).
    fn refresh_header(&mut self) {
        if let Ok(h) = read_header(&self.store) {
            if h.vault_id() == self.header.vault_id() && h.slot_verifies(&self.vk, self.slot) {
                self.header = h;
            }
        }
    }

    /// Hash of the own header unit (sync.md §4.6); `None` for a v1 header.
    fn unit_hash(&self) -> Option<[u8; 32]> {
        let bytes = self.header.to_bytes();
        (bytes.len() == link_merge::HEADER_LEN)
            .then(|| link_ops::unit_hash(&link_merge::unit(&bytes, usize::from(self.slot))))
    }

    /// Records the own header unit as `slot.v` replacing `prev` (sync.md §4.6), with
    /// `duress.set` when `duress` is given. Runs after the header is written, so it is best
    /// effort: the change itself has happened and must not be reported as failed.
    fn record_slot(&mut self, prev: Vec<[u8; 32]>, duress: Option<(bool, Option<Vec<u8>>)>) {
        let Some(hash) = self.unit_hash() else {
            return;
        };
        let t = next_t(&self.state);
        let mut ops = vec![link_ops::slot_v(t, self.slot, hash, &prev)];
        if let Some((on, purge)) = duress {
            ops.push(link_ops::duress_set(t + 1, on, purge.as_deref()));
        }
        let _ = self.append(ops);
    }
}

type Shared = Mutex<Option<Inner>>;

fn lock_shared(m: &Shared) -> MutexGuard<'_, Option<Inner>> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn with_shared<R>(m: &Shared, f: impl FnOnce(&mut Inner) -> Result<R>) -> Result<R> {
    let mut g = lock_shared(m);
    f(g.as_mut().ok_or(Error::Locked)?)
}

fn with_shared_mut<R>(m: &Shared, f: impl FnOnce(&mut Inner) -> Result<R>) -> Result<R> {
    with_shared(m, |i| {
        if i.read_only {
            Err(Error::ReadOnly)
        } else {
            f(i)
        }
    })
}

/// Like `with_shared_mut` through a weak reference; a dropped vault counts as locked.
fn with_weak_mut<R>(w: &Weak<Shared>, f: impl FnOnce(&mut Inner) -> Result<R>) -> Result<R> {
    let shared = w.upgrade().ok_or(Error::Locked)?;
    with_shared_mut(&shared, f)
}

/// Runs `f` while holding the vault guard, so `lock()` waits for it and nothing runs after.
/// Fails with `Locked` once the vault was locked or dropped.
fn while_open<R>(w: &Weak<Shared>, f: impl FnOnce() -> Result<R>) -> Result<R> {
    let shared = w.upgrade().ok_or(Error::Locked)?;
    with_shared(&shared, |_| f())
}

/// Handle to an open vault. `Send + Sync`; usable until `lock()`.
pub struct Vault {
    inner: Arc<Shared>,
}

pub(crate) fn read_header(store: &Store) -> Result<VaultHeader> {
    match fs::read(store.header_path()) {
        Ok(b) => VaultHeader::parse(&b),
        Err(e) if e.kind() == ErrorKind::NotFound => Err(Error::NotAVault),
        Err(_) => Err(Error::Io),
    }
}

fn remove_dir(path: &Path) -> Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(_) => Err(Error::Io),
    }
}

/// Crypto-shredding (crypto §7): the header goes first, so the rest is unrecoverable.
pub(crate) fn shred(store: &Store) -> Result<()> {
    let path = store.header_path();
    let len = fs::metadata(&path).map_err(|_| Error::Io)?.len();
    let mut junk = vec![0u8; usize::try_from(len).map_err(|_| Error::Io)?];
    rng::fill(&mut junk)?;
    let mut f = File::options()
        .write(true)
        .open(&path)
        .map_err(|_| Error::Io)?;
    f.write_all(&junk).map_err(|_| Error::Io)?;
    f.sync_all().map_err(|_| Error::Io)?;
    drop(f);
    fs::remove_file(&path).map_err(|_| Error::Io)?;
    if let Ok(dir) = File::open(store.root()) {
        let _ = dir.sync_all();
    }
    remove_dir(&store.local_dir())?;
    remove_dir(&store.root().join("objects"))?;
    remove_dir(&store.root().join("journal"))
}

/// Finishes a v1 → v2 migration (vault-format §3.3); every step is idempotent. `vk` must own
/// slot 0 of a v1 header.
pub(crate) fn migrate_store(
    store: &Store,
    header: VaultHeader,
    vk: &VaultKey,
) -> Result<VaultHeader> {
    // No automatic filler upgrade for v2 headers any more (security review 2026-12-21, L4): the
    // main vault cannot tell an Inner Enclave from random bytes, so whoever could damage the
    // fillers made the upgrade overwrite one. Headers of the first two 2026.12.3 builds keep
    // their random slots; "delete all Inner Enclaves" writes the fillers.
    let upgraded = if header.is_v1() {
        Some(header::migrate(&header, vk)?)
    } else {
        None
    };
    let header = match upgraded {
        Some(h) => {
            store.write_atomic(&store.header_path(), |f| {
                f.write_all(&h.to_bytes()).map_err(|_| Error::Io)
            })?;
            h
        }
        None => header,
    };
    jrnl::migrate_legacy_segments(store)?;
    ensure_state_files(store)?;
    Ok(header)
}

/// Turns the v2 vault at `root` back into the v1 layout (header, `journal/`, `state.zeo`).
#[cfg(test)]
pub(crate) fn downgrade_to_v1(root: &Path, vk: &VaultKey) {
    let store = Store::new(root);
    let h = read_header(&store).unwrap();
    let vault_id = *h.vault_id();
    let local = read_local_state(&store, vk, vault_id, MAIN_SLOT)
        .unwrap()
        .unwrap();
    fs::write(store.header_path(), header::v1_bytes_for_tests(&h, vk)).unwrap();
    let scan = scan_journal(&store, vk, vault_id, &BTreeSet::new()).unwrap();
    for id in &scan.segments {
        let file = fs::read(store.object_path(id)).unwrap();
        let (_, seg) = jrnl::decode_segment(&file, vk, vault_id, Some(*id)).unwrap();
        let dest = store.segment_path(&seg.device, seg.seq);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::rename(store.object_path(id), dest).unwrap();
    }
    // v1 states are unpadded CBOR.
    let mut w =
        object::write_object(Vec::new(), vk, vault_id, [0xee; 16], ObjectKind::Blob).unwrap();
    w.write_all(&local.encode().unwrap()).unwrap();
    fs::write(store.legacy_state_path(), w.finish().unwrap()).unwrap();
    for slot in 0..header::SLOT_COUNT as u8 {
        fs::remove_file(store.state_path(slot)).unwrap();
    }
}

impl Vault {
    fn from_inner(inner: Inner) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Some(inner))),
        }
    }

    /// Creates a new vault; fails with `Exists` if `vault.zev` is present.
    pub fn create(
        root: &Path,
        password: &str,
        params: KdfParams,
    ) -> Result<(Vault, RecoveryKeyString)> {
        let store = Store::new(root);
        if store.header_path().exists() {
            return Err(Error::Exists);
        }
        let (header, vk, rk) = header::create(password, params)?;
        fs::create_dir_all(root).map_err(|_| Error::Io)?;
        store.write_atomic(&store.header_path(), |f| {
            f.write_all(&header.to_bytes()).map_err(|_| Error::Io)
        })?;
        let device = device_id(&store)?;
        write_local_state(
            &store,
            &vk,
            *header.vault_id(),
            MAIN_SLOT,
            &LocalState::empty(),
        )?;
        ensure_state_files(&store)?;
        let vault = Vault::from_inner(Inner {
            store,
            vk,
            header,
            slot: MAIN_SLOT,
            segments: BTreeSet::new(),
            foreign: BTreeSet::new(),
            device,
            chains: Chains::new(),
            state: State::new(),
            read_only: false,
            duress_enabled: false,
            free_seed: None,
            handles: Vec::new(),
            pending: Vec::new(),
            own_blobs: BTreeSet::new(),
        });
        Ok((vault, rk.encode()))
    }

    /// One Argon2id run; on the duress password the vault is destroyed and replaced.
    /// `boot_time` (kernel boot, Unix seconds) and `now` (Unix seconds) come from the caller;
    /// they refresh the biometric slot, if any (crypto §12).
    pub fn unlock(root: &Path, password: &str, boot_time: u64, now: u64) -> Result<UnlockResult> {
        Self::unlock_with(root, password, boot_time, now, SWEEP_AGE)
    }

    pub(crate) fn unlock_with(
        root: &Path,
        password: &str,
        boot_time: u64,
        now: u64,
        sweep_age: Duration,
    ) -> Result<UnlockResult> {
        let store = Store::new(root);
        let header = read_header(&store)?;
        match header::unlock(&header, password)? {
            UnlockOutcome::Open(vk, slot) => {
                let v = Self::open_with_key(
                    store,
                    header,
                    vk,
                    slot,
                    sweep_age,
                    Some((boot_time, now)),
                )?;
                if v.link_outdated()? {
                    v.lock();
                    return Ok(UnlockResult::WrongPassword);
                }
                Ok(UnlockResult::Open(v))
            }
            UnlockOutcome::Duress(mk) => {
                let params = header.kdf_params();
                // The other devices and the storage (crypto §7.1): noted before the shredding, so
                // nothing that interrupts it loses the order. Never a reason to wait or to fail.
                if link_state::read(&store).is_some_and(|s| s.status != link_state::Status::Off) {
                    let order = mk.and_then(|mk| {
                        purge::unseal(&purge::read_sealed(&store)?, &mk, header.vault_id())
                    });
                    if let Some(order) = order {
                        let _ = purge::post(&store, &order);
                    }
                }
                shred(&store)?;
                // The recovery key of the fresh vault is discarded.
                let (vault, _) = Vault::create(root, password, params)?;
                Ok(UnlockResult::Duress(vault))
            }
            UnlockOutcome::WrongPassword => {
                // Enclave Link: the held-back remote header (sync.md §4.4).
                if let Some(found) = vault_link::candidate_unlock(&store, password)? {
                    if let Some(v) = Self::open_candidate(
                        store,
                        header,
                        found,
                        sweep_age,
                        Some((boot_time, now)),
                    )? {
                        return Ok(UnlockResult::Open(v));
                    }
                }
                Ok(UnlockResult::WrongPassword)
            }
        }
    }

    /// Like `unlock`, with the recovery key; see there for `boot_time` and `now`.
    pub fn unlock_recovery(
        root: &Path,
        recovery_key: &str,
        boot_time: u64,
        now: u64,
    ) -> Result<Vault> {
        Self::open_recovery(root, recovery_key, Some((boot_time, now)))
    }

    fn open_recovery(root: &Path, recovery_key: &str, clock: Option<(u64, u64)>) -> Result<Vault> {
        let rk = RecoveryKey::decode(recovery_key)?;
        let store = Store::new(root);
        let header = read_header(&store)?;
        let (vk, slot) = match header::unlock_recovery(&header, &rk) {
            Ok(found) => found,
            Err(Error::WrongRecoveryKey) => {
                let found = vault_link::candidate_unlock_recovery(&store, &rk)
                    .ok_or(Error::WrongRecoveryKey)?;
                return Self::open_candidate(store, header, found, SWEEP_AGE, clock)?
                    .ok_or(Error::WrongRecoveryKey);
            }
            Err(e) => return Err(e),
        };
        let v = Self::open_with_key(store, header, vk, slot, SWEEP_AGE, clock)?;
        if v.link_outdated()? {
            v.lock();
            return Err(Error::WrongRecoveryKey);
        }
        Ok(v)
    }

    /// Checks a recovery key without opening or changing anything. Returns the slot of the
    /// vault it belongs to: every vault of the file set has its own key.
    pub fn check_recovery(root: &Path, recovery_key: &str) -> Result<u8> {
        let rk = RecoveryKey::decode(recovery_key)?;
        let store = Store::new(root);
        match header::unlock_recovery(&read_header(&store)?, &rk) {
            Ok((_, slot)) => Ok(slot),
            Err(Error::WrongRecoveryKey) => vault_link::candidate_unlock_recovery(&store, &rk)
                .map(|(_, slot, _)| slot)
                .ok_or(Error::WrongRecoveryKey),
            Err(e) => Err(e),
        }
    }

    /// Forgotten password: sets `new` for the vault that `recovery_key` belongs to, replaces
    /// that key and opens the vault. Both changes go into one atomic header write, so either
    /// the old key still works or the new password and the returned key do. Every other vault,
    /// its passwords and the duress password stay as they are; `PasswordInUse` covers all of
    /// them alike. In the main vault Face ID and PIN are removed, as with `change_password`.
    pub fn reset_password(
        root: &Path,
        recovery_key: &str,
        new: &str,
    ) -> Result<(Vault, RecoveryKeyString)> {
        // No clock: the quick-unlock slots must not be refreshed by a key.
        let vault = Self::open_recovery(root, recovery_key, None)?;
        let rk = vault.with(|i| {
            i.refresh_header();
            let before = i.unit_hash();
            let h =
                header::change_password(&i.header, &i.vk, i.slot, new).map_err(|e| match e {
                    Error::DuressEqualsPassword => Error::PasswordInUse,
                    e => e,
                })?;
            let (h, rk) = header::rotate_recovery(&h, &i.vk, i.slot)?;
            i.write_header(h)?;
            // From here on nothing fails: the new password and key are in effect.
            if !i.read_only {
                // A vault opened read-only (possible rollback) stays so and can still be
                // reset: otherwise its owner could not get to the data any more.
                i.record_slot(before.into_iter().collect(), None);
            }
            if i.slot == MAIN_SLOT {
                let _ = biometric::remove(&i.store, Kind::Biometric);
                let _ = biometric::remove_pin(&i.store);
            }
            Ok(rk.encode())
        })?;
        Ok((vault, rk))
    }

    /// Unlocks with the device-bound `bio_key` (crypto §12). Never triggers duress and does
    /// not extend the slot's validity. Fails with `BiometricInvalid` if the slot, the key or
    /// the header do not match, and with `BiometricExpired` after a reboot or once
    /// `now >= expires_at`.
    pub fn unlock_biometric(
        root: &Path,
        bio_key: &BioKey,
        boot_time: u64,
        now: u64,
    ) -> Result<Vault> {
        let store = Store::new(root);
        let header = read_header(&store)?;
        let bytes = biometric::read(&store, Kind::Biometric)?.ok_or(Error::BiometricInvalid)?;
        let vk = Self::open_slot(Kind::Biometric, &bytes, &header, bio_key, boot_time, now)?;
        Self::open_with_key(store, header, vk, MAIN_SLOT, SWEEP_AGE, None)
    }

    /// Unlocks with the PIN and the device-bound `se_secret` (crypto §12). One attempt: the
    /// slot is removed before the PIN is tried and written back only if the PIN was right, so
    /// a wrong PIN or an interrupted attempt leaves only the master password. The biometric
    /// slot is paused with it, so Face ID also waits for the master password. Fails with
    /// `InvalidInput` for a malformed PIN (slot kept), `PinInvalid` (slot gone) and
    /// `PinExpired` (slot kept until a password unlock refreshes it).
    pub fn unlock_pin(
        root: &Path,
        se_secret: &BioKey,
        pin: &str,
        boot_time: u64,
        now: u64,
    ) -> Result<Vault> {
        let pin = Self::pin_secret(root, pin)?;
        Self::unlock_pin_with(root, se_secret, &pin, boot_time, now)
    }

    /// The Argon2id run of one PIN entry, for the keychain and then for `unlock_pin_with`.
    /// Reads only the vault id, which is not secret.
    pub fn pin_secret(root: &Path, pin: &str) -> Result<PinSecret> {
        PinSecret::new(pin, read_header(&Store::new(root))?.vault_id())
    }

    /// `unlock_pin` with the Argon2id run done already.
    pub fn unlock_pin_with(
        root: &Path,
        se_secret: &BioKey,
        pin: &PinSecret,
        boot_time: u64,
        now: u64,
    ) -> Result<Vault> {
        let store = Store::new(root);
        let header = read_header(&store)?;
        if pin.vault_id() != header.vault_id() {
            return Err(Error::InvalidInput);
        }
        // Take the slot before reading it: a concurrent attempt finds nothing to take.
        if !biometric::pause_pin(&store)? {
            return Err(Error::PinInvalid);
        }
        // Before the PIN is evaluated, so an interrupted attempt also leaves Face ID paused.
        biometric::pause_biometric(&store)?;
        let bytes = biometric::read_paused_pin(&store)?.ok_or(Error::PinInvalid)?;
        let key = pin.key(se_secret);
        match Self::open_slot(Kind::Pin, &bytes, &header, &key, boot_time, now) {
            Ok(vk) => {
                biometric::resume_pin(&store)?;
                biometric::resume_biometric(&store)?;
                Self::open_with_key(store, header, vk, MAIN_SLOT, SWEEP_AGE, None)
            }
            // The PIN was right (the slot unwrapped); only the policy has run out. The next
            // password unlock refreshes it, so the slot stays active.
            Err(Error::PinExpired) => {
                biometric::resume_pin(&store)?;
                biometric::resume_biometric(&store)?;
                Err(Error::PinExpired)
            }
            Err(e) => Err(e),
        }
    }

    /// Unwraps and checks a quick-unlock slot: key, header MAC, policy MAC, boot and expiry.
    fn open_slot(
        kind: Kind,
        bytes: &[u8],
        header: &VaultHeader,
        key: &BioKey,
        boot_time: u64,
        now: u64,
    ) -> Result<VaultKey> {
        let slot = biometric::Slot::parse(kind, bytes)?;
        let vault_id = *header.vault_id();
        let vk = slot.unwrap_vk(key, &vault_id)?;
        header.verify_mac(&vk).map_err(|_| kind.invalid())?;
        slot.verify_policy(&vk, &vault_id)?;
        // A boot time of 0 is a failed reading, not a boot: the rule must not end up off
        // (security review 2026-12-21, audit N4).
        if boot_time == 0 || slot.boot_time != boot_time || now >= slot.expires_at {
            // `vk` is zeroized on drop.
            return Err(kind.expired());
        }
        Ok(vk)
    }

    /// Intruder photo (crypto §12) while the vault is locked: seals one camera frame to the
    /// intruder key. Returns false if the feature is off.
    pub fn capture_intruder(
        root: &Path,
        at_ms: u64,
        attempt: Attempt,
        jpeg: &[u8],
    ) -> Result<bool> {
        let store = Store::new(root);
        let header = read_header(&store)?;
        intruder::capture(&store, header.vault_id(), at_ms, attempt, jpeg)
    }

    /// True if intruder photos are on; usable while the vault is locked.
    pub fn intruder_enabled_at(root: &Path) -> bool {
        intruder::is_enabled(&Store::new(root))
    }

    /// True if a biometric slot exists at `root`; usable while the vault is locked.
    pub fn biometric_slot_exists(root: &Path) -> bool {
        biometric::slot_path(&Store::new(root), Kind::Biometric).exists()
    }

    /// Deletes the biometric slot, active or paused, without opening the vault.
    pub fn remove_biometric_slot(root: &Path) -> Result<()> {
        biometric::remove_biometric(&Store::new(root))
    }

    /// True if a PIN slot exists at `root`, active or paused; usable while the vault is locked.
    pub fn pin_slot_exists(root: &Path) -> bool {
        let store = Store::new(root);
        biometric::slot_path(&store, Kind::Pin).exists()
            || biometric::paused_pin_path(&store).exists()
    }

    /// True if the PIN slot is paused: the next unlock needs the master password.
    pub fn pin_slot_paused(root: &Path) -> bool {
        let store = Store::new(root);
        !biometric::slot_path(&store, Kind::Pin).exists()
            && biometric::paused_pin_path(&store).exists()
    }

    /// True if the active biometric slot has expired (reboot or validity), read without a key:
    /// a hint for the lock screen, not a security check.
    pub fn biometric_slot_expired(root: &Path, boot_time: u64, now: u64) -> bool {
        biometric::expired_hint(&Store::new(root), Kind::Biometric, boot_time, now)
    }

    /// True if the active PIN slot has expired (reboot or validity), read without a key:
    /// a hint for the lock screen, not a security check.
    pub fn pin_slot_expired(root: &Path, boot_time: u64, now: u64) -> bool {
        biometric::expired_hint(&Store::new(root), Kind::Pin, boot_time, now)
    }

    /// Pauses the PIN slot until the next password or recovery unlock, e.g. on a manual lock.
    pub fn pause_pin_slot(root: &Path) -> Result<()> {
        biometric::pause_pin(&Store::new(root)).map(|_| ())
    }

    /// True if Face ID is paused by a wrong PIN: the next unlock needs the master password.
    pub fn biometric_slot_paused(root: &Path) -> bool {
        let store = Store::new(root);
        !biometric::slot_path(&store, Kind::Biometric).exists()
            && biometric::paused_biometric_path(&store).exists()
    }

    /// After a PIN the Secure Enclave rejected before the core saw it: pauses PIN and Face ID
    /// until the next password or recovery unlock, like a wrong PIN in `unlock_pin`.
    pub fn pause_after_wrong_pin(root: &Path) -> Result<()> {
        let store = Store::new(root);
        biometric::pause_pin(&store)?;
        biometric::pause_biometric(&store).map(|_| ())
    }

    /// Deletes the PIN slot, active or paused, without opening the vault.
    pub fn remove_pin_slot(root: &Path) -> Result<()> {
        biometric::remove_pin(&Store::new(root))
    }

    /// `clock` is `(boot_time, now)` for refreshing the quick-unlock slots.
    fn open_with_key(
        store: Store,
        header: VaultHeader,
        vk: VaultKey,
        slot: u8,
        sweep_age: Duration,
        clock: Option<(u64, u64)>,
    ) -> Result<Vault> {
        let vault_id = *header.vault_id();
        store.cleanup_tmp()?;
        let header = migrate_store(&store, header, &vk)?;
        let device = device_id(&store)?;
        let local = read_local_state(&store, &vk, vault_id, slot);
        // Objects known from the cache are not opened again (vault-format §5.1.1).
        let mut skip = BTreeSet::new();
        if let Ok(Some(l)) = &local {
            skip.extend(referenced_objects(&l.index));
            skip.extend(l.foreign.iter().copied());
        }
        // With Enclave Link chains may be incomplete while a pass is running (vault-format §9.3).
        let linked = link_state::is_on(&store);
        let scan = jrnl::scan_journal_with(&store, &vk, vault_id, &skip, linked)?;
        let present: BTreeSet<_> = store.list_objects()?.into_iter().collect();
        let mut foreign = scan.foreign;
        if let Ok(Some(l)) = &local {
            foreign.extend(l.foreign.intersection(&present).copied());
        }
        let chains = scan.chains;
        let state = State::fold(chains.values().flatten());
        let duress_enabled = matches!(&local, Ok(Some(l)) if l.duress_enabled);
        let facts = link_ops::Facts::from_chains(&chains);
        let free_seed = match &local {
            Ok(Some(l)) if slot != MAIN_SLOT => l.free_seed.or(facts.seed).map(Zeroizing::new),
            _ if slot != MAIN_SLOT => facts.seed.map(Zeroizing::new),
            _ => None,
        };
        // The local flag counts; a vault synced in from other devices takes the journal's.
        let duress_enabled = match &local {
            Ok(Some(_)) => duress_enabled,
            _ => slot == MAIN_SLOT && facts.duress == Some(true),
        };
        // A missing or unreadable state next to a non-empty journal counts as rollback
        // (vault-format §6): deleting the file must not switch detection off.
        let read_only = match local {
            Ok(Some(l)) => match check_rollback(&l, &chains) {
                Ok(()) => false,
                Err(Error::RollbackDetected) => true,
                Err(e) => return Err(e),
            },
            // Trust on first use (vault-format §9.3): a vault synced in from other devices.
            Ok(None) | Err(_) => !chains.is_empty() && !(linked && !chains.contains_key(&device)),
        };
        let inner = Inner {
            store,
            vk,
            header,
            slot,
            segments: scan.segments,
            foreign,
            device,
            chains,
            state,
            read_only,
            duress_enabled,
            free_seed,
            handles: Vec::new(),
            pending: scan.pending,
            own_blobs: scan.blobs,
        };
        let mut inner = inner;
        if !read_only {
            // Quick-unlock slots belong to the main vault only.
            if let (Some((boot_time, now)), MAIN_SLOT) = (clock, slot) {
                // Best effort: an unrefreshed slot only means quick unlock asks for the password.
                // The password also ends a PIN pause and the Face ID pause of a wrong PIN.
                let _ = biometric::resume_pin(&inner.store);
                let _ = biometric::resume_biometric(&inner.store);
                for kind in [Kind::Biometric, Kind::Pin] {
                    let _ = biometric::refresh(
                        &inner.store,
                        kind,
                        &inner.vk,
                        &vault_id,
                        boot_time,
                        now,
                    );
                }
            }
            // Inner Enclaves from before 2027.1.2 put their seed into the journal (§9.2).
            if inner.slot != MAIN_SLOT && facts.seed.is_none() {
                if let Some(seed) = inner.free_seed.as_deref().copied() {
                    let t = next_t(&inner.state);
                    inner.append(vec![link_ops::vault_seed(t, &seed)])?;
                }
            }
            inner.persist_local();
            inner.store_purge();
            inner.store.cleanup_staging()?;
            // Objects that reached the remote are handled by the sync rules (sync.md §6.3).
            let mut keep = inner.segments.clone();
            if let Some(ls) = link_state::read(&inner.store) {
                keep.extend(ls.base);
            }
            sweep(
                &inner.store,
                &inner.vk,
                vault_id,
                &inner.state,
                &keep,
                sweep_age,
            )?;
        }
        Ok(Vault::from_inner(inner))
    }

    fn guard(&self) -> MutexGuard<'_, Option<Inner>> {
        lock_shared(&self.inner)
    }

    fn with<R>(&self, f: impl FnOnce(&mut Inner) -> Result<R>) -> Result<R> {
        with_shared(&self.inner, f)
    }

    fn with_mut<R>(&self, f: impl FnOnce(&mut Inner) -> Result<R>) -> Result<R> {
        with_shared_mut(&self.inner, f)
    }

    /// Writes the encrypted export (vault-format §7) atomically to `path`.
    /// `progress` receives `(bytes done, bytes total)` of the entry data.
    pub fn export_to(&self, path: &Path, progress: impl FnMut(u64, u64)) -> Result<()> {
        let (store, header, key, files) = self.with(|i| {
            Ok((
                i.store.clone(),
                header::export_header(&i.header, &i.vk, i.slot)?.to_bytes(),
                export_mac_key(&i.vk, &i.vault_id()),
                export::plan(&i.store, &i.state, &i.segments)?,
            ))
        })?;
        export::write_export(&store, &header, &key, &files, path, progress)
    }

    /// Restores an export into `root` or merges it into the vault with the same id.
    /// A different vault at `root` is never overwritten (`DifferentVault`).
    pub fn import_from(
        root: &Path,
        export_path: &Path,
        secret: ImportSecret,
    ) -> Result<ImportOutcome> {
        export::import(
            root,
            export_path,
            |h| export::unlock_secret(h, &secret),
            None,
        )
    }

    /// Merges an export of this vault into the open vault and refreshes the state.
    /// Duress is disabled afterwards, as for a restore.
    pub fn import_into(&self, export_path: &Path, secret: ImportSecret) -> Result<ImportOutcome> {
        self.with_mut(|i| {
            let outcome = export::import(
                i.store.root(),
                export_path,
                |h| export::unlock_secret(h, &secret),
                Some(&i.vk),
            )?;
            i.header = read_header(&i.store)?;
            if i.slot == MAIN_SLOT {
                i.duress_enabled = false;
            }
            let scan = scan_journal(&i.store, &i.vk, i.vault_id(), &i.foreign)?;
            i.foreign.extend(scan.foreign);
            i.segments = scan.segments;
            i.chains = scan.chains;
            i.state = State::fold(i.chains.values().flatten());
            i.persist_local();
            Ok(outcome)
        })
    }

    /// Replaces this vault with the export at `export_path`. `current_password` is checked
    /// against the on-disk header. The export is unlocked, verified and staged completely
    /// before anything is erased; any failure up to then leaves this vault untouched.
    /// The handle is locked afterwards; the restored vault opens with the export's secret
    /// and has duress disabled.
    pub fn replace_from_backup(
        &self,
        current_password: &str,
        export_path: &Path,
        secret: ImportSecret,
    ) -> Result<()> {
        let mut g = self.guard();
        let i = g.as_mut().ok_or(Error::Locked)?;
        if i.read_only {
            return Err(Error::ReadOnly);
        }
        // Replacing shreds the whole file set, so a sub vault must not do it.
        i.main_only()?;
        i.check_password(current_password)?;
        let store = i.store.clone();
        let staged = export::stage_export(
            store.root(),
            export_path,
            |h| export::unlock_secret(h, &secret),
            |_, _| Ok(()),
        )?;
        *g = None;
        shred(&store)?;
        staged.commit_restore(&store)
    }

    /// Drops all keys. Readers, writers and sessions obtained earlier fail with `Locked`
    /// on their next call and drop their own data key.
    pub fn lock(&self) {
        *self.guard() = None;
    }

    /// Ends read-only mode after a detected rollback: the owner confirms the files as they
    /// are with the master password, and a fresh local state is written (vault-format §6).
    pub fn accept_current_state(&self, password: &str) -> Result<()> {
        self.with(|i| {
            i.check_password(password)?;
            i.try_persist_local()?;
            i.read_only = false;
            Ok(())
        })
    }

    /// True after a rollback was detected at unlock, and once locked.
    pub fn is_read_only(&self) -> bool {
        self.guard().as_ref().is_none_or(|i| i.read_only)
    }

    pub fn items(&self) -> Result<Vec<ItemSummary>> {
        self.with(|i| {
            Ok(i.state
                .items()
                .map(|it| ItemSummary {
                    id: it.id,
                    kind: it.kind,
                    meta: it.meta.clone(),
                    objects: it
                        .objects
                        .iter()
                        .filter_map(|(r, o)| Some((ObjectRole::parse(r)?, *o)))
                        .collect(),
                    albums: i
                        .state
                        .albums()
                        .filter(|a| {
                            i.state
                                .album_members(&a.id)
                                .is_some_and(|m| m.contains(&it.id))
                        })
                        .map(|a| a.id)
                        .collect(),
                    hidden_in_all: i.state.is_hidden_in_all(&it.id),
                })
                .collect())
        })
    }

    /// Creates an album (`album.add`); the name is trimmed and NFC-normalized.
    pub fn create_album(&self, name: &str) -> Result<AlbumId> {
        self.create_album_of(name, AlbumKind::Photos, None)
    }

    /// Creates a document folder (`folder.add`, vault-format §5.2.1), optionally inside a
    /// top-level folder; folders nest two levels deep.
    pub fn create_folder(&self, name: &str, parent: Option<AlbumId>) -> Result<AlbumId> {
        self.create_album_of(name, AlbumKind::Documents, parent)
    }

    fn create_album_of(
        &self,
        name: &str,
        kind: AlbumKind,
        parent: Option<AlbumId>,
    ) -> Result<AlbumId> {
        let name = clean_album_name(name).ok_or(Error::InvalidInput)?;
        self.with_mut(|i| {
            if let Some(p) = parent {
                let pa = i.state.album(&p).ok_or(Error::NotFound)?;
                // Only a top-level folder takes subfolders.
                if pa.kind != AlbumKind::Documents || pa.parent.is_some() {
                    return Err(Error::InvalidInput);
                }
            }
            let album = AlbumId(rng::array::<16>(&mut OsRandom)?);
            let t = next_t(&i.state);
            i.append(vec![Op::AlbumAdd {
                t,
                album,
                name,
                kind,
                parent,
            }])?;
            Ok(album)
        })
    }

    pub fn rename_album(&self, id: AlbumId, name: &str) -> Result<()> {
        let name = clean_album_name(name).ok_or(Error::InvalidInput)?;
        self.with_mut(|i| {
            if i.state.album(&id).is_none() {
                return Err(Error::NotFound);
            }
            let t = next_t(&i.state);
            i.append(vec![Op::AlbumSet {
                t,
                album: id,
                field: "name".to_owned(),
                value: Value::text(&name),
            }])
        })
    }

    /// Sets (`Some`) or removes (`None`) the view-lock code of an album. The code must be
    /// four ASCII digits. It is a view lock only: the digest is stored in the encrypted
    /// journal and adds no encryption of its own.
    pub fn set_album_pin(&self, id: AlbumId, code: Option<&str>) -> Result<()> {
        let value = match code {
            None => Value::Null,
            Some(c) if valid_album_code(c) => {
                let salt = rng::array::<16>(&mut OsRandom)?;
                let digest = album_pin_digest(c.as_bytes(), &salt, &id.0);
                let mut pin = salt.to_vec();
                pin.extend_from_slice(&*digest);
                Value::Bytes(pin)
            }
            Some(_) => return Err(Error::InvalidInput),
        };
        self.set_album_field(id, "pin", value)
    }

    /// Checks a view-lock code in constant time; false if the album has no code.
    pub fn verify_album_pin(&self, id: AlbumId, code: &str) -> Result<bool> {
        self.with(|i| {
            let album = i.state.album(&id).ok_or(Error::NotFound)?;
            let Some(pin) = &album.pin else {
                return Ok(false);
            };
            if !valid_album_code(code) || pin.len() != ALBUM_PIN_LEN {
                return Ok(false);
            }
            let (salt, want) = pin.split_at(16);
            let salt: [u8; 16] = salt.try_into().map_err(|_| Error::Cbor)?;
            let got = album_pin_digest(code.as_bytes(), &salt, &id.0);
            Ok(bool::from(got.as_slice().ct_eq(want)))
        })
    }

    /// Sets whether the album's items appear in All Photos.
    pub fn set_album_show_in_all(&self, id: AlbumId, show: bool) -> Result<()> {
        self.set_album_field(id, "show_in_all", Value::Bool(show))
    }

    fn set_album_field(&self, id: AlbumId, field: &str, value: Value) -> Result<()> {
        self.with_mut(|i| {
            if i.state.album(&id).is_none() {
                return Err(Error::NotFound);
            }
            let t = next_t(&i.state);
            i.append(vec![Op::AlbumSet {
                t,
                album: id,
                field: field.to_owned(),
                value,
            }])
        })
    }

    /// Tombstones the album (`album.del`); items are untouched.
    /// Deletes an album or folder. A folder's subfolders are deleted with it, or, with
    /// `keep_subfolders`, move up to the top level in the same segment (vault-format §5.2.1).
    pub fn delete_album(&self, id: AlbumId, keep_subfolders: bool) -> Result<()> {
        self.with_mut(|i| {
            if i.state.album(&id).is_none() {
                return Err(Error::NotFound);
            }
            let children: Vec<AlbumId> = i
                .state
                .albums()
                .filter(|a| a.id != id && i.state.folder_parent(&a.id) == Some(id))
                .map(|a| a.id)
                .collect();
            let t0 = next_t(&i.state);
            let mut ops = vec![Op::AlbumDel { t: t0, album: id }];
            for (t, album) in (t0 + 1..).zip(children) {
                ops.push(if keep_subfolders {
                    Op::AlbumSet {
                        t,
                        album,
                        field: "parent".to_owned(),
                        value: Value::Null,
                    }
                } else {
                    Op::AlbumDel { t, album }
                });
            }
            i.append(ops)
        })
    }

    /// Adds items to an album in one segment (`album.put`); adding a member again is a no-op.
    pub fn add_to_album(&self, id: AlbumId, items: &[ItemId]) -> Result<()> {
        self.album_membership(id, items, true)
    }

    /// Removes items from an album in one segment (`album.pop`).
    pub fn remove_from_album(&self, id: AlbumId, items: &[ItemId]) -> Result<()> {
        self.album_membership(id, items, false)
    }

    fn album_membership(&self, id: AlbumId, items: &[ItemId], add: bool) -> Result<()> {
        self.with_mut(|i| {
            let members = i.state.album_members(&id).ok_or(Error::NotFound)?;
            let kind = i.state.album(&id).ok_or(Error::NotFound)?.kind;
            let items: BTreeSet<_> = items.iter().copied().collect();
            for it in &items {
                let item = i.state.item(it).ok_or(Error::NotFound)?;
                // Documents go only into folders, photos and videos only into albums.
                if add && !kind.accepts(item.kind) {
                    return Err(Error::InvalidInput);
                }
            }
            let ops: Vec<_> = items
                .iter()
                .filter(|it| members.contains(it) != add)
                .zip(next_t(&i.state)..)
                .map(|(&item, t)| {
                    if add {
                        Op::AlbumPut { t, album: id, item }
                    } else {
                        Op::AlbumPop { t, album: id, item }
                    }
                })
                .collect();
            if ops.is_empty() {
                return Ok(());
            }
            i.append(ops)
        })
    }

    /// Live albums, ordered by name (then id).
    pub fn albums(&self) -> Result<Vec<AlbumSummary>> {
        self.with(|i| {
            let mut out: Vec<_> = i
                .state
                .albums()
                .map(|a| {
                    let members = i.state.album_members(&a.id);
                    // Trashed items are not part of album views.
                    let visible = || {
                        members
                            .into_iter()
                            .flatten()
                            .filter_map(|id| i.state.item(id))
                            .filter(|it| it.meta.trashed.is_none())
                    };
                    let cover = visible()
                        .max_by_key(|it| (it.meta.created.unwrap_or(it.meta.imported), it.id))
                        .map(|it| it.id);
                    AlbumSummary {
                        id: a.id,
                        name: a.name.clone(),
                        item_count: visible().count() as u64,
                        cover_item: cover,
                        locked: a.locked(),
                        show_in_all: a.shows_in_all(),
                        kind: a.kind,
                        parent: i.state.folder_parent(&a.id),
                        trashed_at: a.trashed,
                    }
                })
                .collect();
            out.sort_by(|a, b| (&a.name, a.id).cmp(&(&b.name, b.id)));
            Ok(out)
        })
    }

    /// Members of a live album without trashed items, ordered by id.
    pub fn album_items(&self, id: AlbumId) -> Result<Vec<ItemId>> {
        self.with(|i| {
            let m = i.state.album_members(&id).ok_or(Error::NotFound)?;
            Ok(m.iter()
                .copied()
                .filter(|it| !i.state.is_trashed(it))
                .collect())
        })
    }

    pub fn begin_import(&self, kind: ItemKind, meta: ItemMeta) -> Result<ImportSession> {
        let store = self.with_mut(|i| Ok(i.store.clone()))?;
        Ok(ImportSession {
            vault: Arc::downgrade(&self.inner),
            store,
            kind,
            meta,
            objects: Arc::default(),
        })
    }

    /// Saves a text note (vault-format §5.2.3) and returns its new item id. `base` is the
    /// version that was edited, `None` for a new note. Versions are immutable: the new one is
    /// added to the folders of `base` and `base` is deleted, all in one segment. If `base` is
    /// gone (another device replaced or deleted it), or for a new note, the folders are
    /// `folders`, as far as they are live; the other device's version stays as it is.
    ///
    /// A blank text is never written: `base`, if there is one, goes to the trash as it was
    /// last saved, and the result is `None`.
    pub fn save_note(
        &self,
        base: Option<ItemId>,
        folders: &[AlbumId],
        text: &str,
        now_ms: u64,
    ) -> Result<Option<ItemId>> {
        self.with_mut(|i| {
            let old = base.and_then(|b| i.state.item(&b)).cloned();
            if old.as_ref().is_some_and(|o| !o.is_note()) {
                return Err(Error::InvalidInput);
            }
            let t = next_t(&i.state);
            let Some(name) = note_name(text) else {
                if let Some(o) = old.filter(|o| o.meta.trashed.is_none()) {
                    i.append(vec![Op::ItemSet {
                        t,
                        item: o.id,
                        field: "trashed".to_owned(),
                        value: Value::Uint(now_ms),
                    }])?;
                }
                return Ok(None);
            };
            let into: BTreeSet<AlbumId> = match &old {
                Some(o) => i
                    .state
                    .albums()
                    .filter(|a| {
                        let members = i.state.album_members(&a.id);
                        a.trashed.is_none() && members.is_some_and(|m| m.contains(&o.id))
                    })
                    .map(|a| a.id)
                    .collect(),
                None => folders
                    .iter()
                    .filter(|f| {
                        i.state
                            .album(f)
                            .is_some_and(|a| a.kind == AlbumKind::Documents && a.trashed.is_none())
                    })
                    .copied()
                    .collect(),
            };
            let object = rng::array::<16>(&mut OsRandom)?;
            let item = ItemId(rng::array::<16>(&mut OsRandom)?);
            let mut w = write_object(Vec::new(), &i.vk, i.vault_id(), object, ObjectKind::Blob)?;
            w.write_all(text.as_bytes())?;
            let file = w.finish()?;
            let path = i.store.object_path(&object);
            i.store
                .write_atomic(&path, |f| f.write_all(&file).map_err(|_| Error::Io))?;
            let mut ops = vec![Op::ItemAdd {
                t,
                item,
                kind: ItemKind::Document,
                objects: BTreeMap::from([(ObjectRole::Original.as_str().to_owned(), object)]),
                meta: ItemMeta {
                    filename: Some(format!("{name}.txt")),
                    imported: i64::try_from(now_ms).map_err(|_| Error::InvalidInput)?,
                    mime: Some(NOTE_MIME.to_owned()),
                    size: Some(text.len() as u64),
                    ..ItemMeta::default()
                },
            }];
            ops.extend(
                (t + 1..)
                    .zip(into)
                    .map(|(t, album)| Op::AlbumPut { t, album, item }),
            );
            if let Some(o) = &old {
                ops.push(Op::ItemDel {
                    t: t + ops.len() as u64,
                    item: o.id,
                });
            }
            if let Err(e) = i.append(ops) {
                let _ = i.store.delete_object(&object);
                return Err(e);
            }
            if let Some(o) = old {
                link_state::enqueue(&i.store, o.objects.values().copied());
                for x in o.objects.values() {
                    // Best effort; leftovers are removed by the sweep.
                    let _ = i.store.delete_object(x);
                }
            }
            Ok(Some(item))
        })
    }

    /// Opens an object referenced by a live item.
    pub fn open_object(&self, id: ObjectId) -> Result<GuardedReader> {
        self.with(|i| {
            if !i
                .state
                .items()
                .any(|it| it.objects.values().any(|o| *o == id))
            {
                return Err(Error::NotFound);
            }
            let f = File::open(i.store.object_path(&id)).map_err(|e| match e.kind() {
                ErrorKind::NotFound => Error::NotFound,
                _ => Error::Io,
            })?;
            let reader = open_object(f, &i.vk, i.vault_id(), Some(id))?;
            let len = reader.plaintext_len();
            let slot = Arc::new(Mutex::new(Some(reader)));
            i.track(OpenHandle::Reader(Arc::downgrade(&slot)));
            Ok(GuardedReader {
                len,
                reader: slot,
                vault: Arc::downgrade(&self.inner),
            })
        })
    }

    /// Commits the tombstones first, then deletes the referenced objects.
    pub fn delete_items(&self, ids: &[ItemId]) -> Result<()> {
        self.with_mut(|i| i.delete_items(ids))
    }

    /// Moves items to the trash in one segment (`item.set trashed`); items already in the
    /// trash keep their date.
    pub fn trash_items(&self, ids: &[ItemId], now_ms: u64) -> Result<()> {
        self.set_trashed(ids, Some(now_ms))
    }

    /// Takes items out of the trash in one segment; items not in the trash are skipped.
    pub fn restore_items(&self, ids: &[ItemId]) -> Result<()> {
        self.set_trashed(ids, None)
    }

    fn set_trashed(&self, ids: &[ItemId], at: Option<u64>) -> Result<()> {
        self.with_mut(|i| {
            let ids: BTreeSet<_> = ids.iter().copied().collect();
            if ids.iter().any(|id| i.state.item(id).is_none()) {
                return Err(Error::NotFound);
            }
            let value = at.map_or(Value::Null, Value::Uint);
            let ops: Vec<_> = ids
                .iter()
                .filter(|id| i.state.is_trashed(id) == at.is_none())
                .zip(next_t(&i.state)..)
                .map(|(&item, t)| Op::ItemSet {
                    t,
                    item,
                    field: "trashed".to_owned(),
                    value: value.clone(),
                })
                .collect();
            if ops.is_empty() {
                return Ok(());
            }
            i.append(ops)
        })
    }

    /// Moves a folder, its subfolders and their live documents to the trash in one segment,
    /// all with `now_ms` (vault-format §5.2.1).
    pub fn trash_folder(&self, id: AlbumId, now_ms: u64) -> Result<()> {
        self.with_mut(|i| {
            let folder = i.state.album(&id).ok_or(Error::NotFound)?;
            if folder.kind != AlbumKind::Documents || folder.trashed.is_some() {
                return Err(Error::InvalidInput);
            }
            let folders = i.folder_tree(id);
            let docs: BTreeSet<ItemId> = folders
                .iter()
                .flat_map(|f| i.state.album_members(f).into_iter().flatten())
                .filter(|it| !i.state.is_trashed(it))
                .copied()
                .collect();
            let ops = Self::trash_ops(&i.state, &folders, &docs, Value::Uint(now_ms));
            i.append(ops)
        })
    }

    /// Brings a trashed folder back with its subfolders and the documents trashed with it.
    pub fn restore_folder(&self, id: AlbumId) -> Result<()> {
        self.with_mut(|i| {
            let folder = i.state.album(&id).ok_or(Error::NotFound)?;
            let at = folder.trashed.ok_or(Error::InvalidInput)?;
            let folders: Vec<AlbumId> = i
                .folder_tree(id)
                .into_iter()
                .filter(|f| i.state.album(f).is_some_and(|a| a.trashed == Some(at)))
                .collect();
            let docs = i.trashed_with(&folders, at);
            let ops = Self::trash_ops(&i.state, &folders, &docs, Value::Null);
            i.append(ops)
        })
    }

    /// `trashed` on folders and documents in one segment; `Value::Null` restores.
    fn trash_ops(
        state: &State,
        folders: &[AlbumId],
        docs: &BTreeSet<ItemId>,
        value: Value,
    ) -> Vec<Op> {
        let t0 = next_t(state);
        let mut ops: Vec<Op> = folders
            .iter()
            .zip(t0..)
            .map(|(&album, t)| Op::AlbumSet {
                t,
                album,
                field: "trashed".to_owned(),
                value: value.clone(),
            })
            .collect();
        let t1 = t0 + ops.len() as u64;
        ops.extend(docs.iter().zip(t1..).map(|(&item, t)| Op::ItemSet {
            t,
            item,
            field: "trashed".to_owned(),
            value: value.clone(),
        }));
        ops
    }

    /// Deletes a trashed folder for good: the documents trashed with it (tombstones, then
    /// blobs), then the folder and its subfolders.
    pub fn delete_trashed_folder(&self, id: AlbumId) -> Result<()> {
        self.with_mut(|i| {
            let folder = i.state.album(&id).ok_or(Error::NotFound)?;
            let at = folder.trashed.ok_or(Error::InvalidInput)?;
            let folders = i.folder_tree(id);
            let docs: Vec<ItemId> = i.trashed_with(&folders, at).into_iter().collect();
            i.delete_items(&docs)?;
            let ops = folders
                .into_iter()
                .zip(next_t(&i.state)..)
                .map(|(album, t)| Op::AlbumDel { t, album })
                .collect();
            i.append(ops)
        })
    }

    /// Permanently deletes items trashed at least `TRASH_RETENTION_MS` ago (tombstones
    /// first, then blobs), then folders trashed as long; returns the number of deleted items.
    pub fn purge_expired(&self, now_ms: u64) -> Result<u64> {
        let count = self.purge_expired_items(now_ms)?;
        self.with_mut(|i| {
            let expired: Vec<AlbumId> = i
                .state
                .albums()
                .filter(|a| {
                    a.trashed
                        .is_some_and(|t| t.saturating_add(TRASH_RETENTION_MS) <= now_ms)
                })
                .map(|a| a.id)
                .collect();
            if expired.is_empty() {
                return Ok(());
            }
            let ops = expired
                .into_iter()
                .zip(next_t(&i.state)..)
                .map(|(album, t)| Op::AlbumDel { t, album })
                .collect();
            i.append(ops)
        })?;
        Ok(count)
    }

    fn purge_expired_items(&self, now_ms: u64) -> Result<u64> {
        self.with_mut(|i| {
            let expired: Vec<ItemId> = i
                .state
                .items()
                .filter(|it| {
                    it.meta
                        .trashed
                        .is_some_and(|t| t.saturating_add(TRASH_RETENTION_MS) <= now_ms)
                })
                .map(|it| it.id)
                .collect();
            i.delete_items(&expired)?;
            Ok(expired.len() as u64)
        })
    }

    /// Sets a metadata field (`item.set`); `Value::Null` clears optional fields.
    pub fn set_meta(&self, item: ItemId, field: &str, value: Value) -> Result<()> {
        let valid = match field {
            "filename" | "mime" => matches!(value, Value::Null) || value.as_str().is_some(),
            "created" => matches!(value, Value::Null) || value.as_i64().is_some(),
            "imported" => value.as_i64().is_some(),
            "width" | "height" | "duration" | "size" | "trashed" => {
                matches!(value, Value::Null) || value.as_u64().is_some()
            }
            _ => false,
        };
        if !valid {
            return Err(Error::InvalidInput);
        }
        self.with_mut(|i| {
            if i.state.item(&item).is_none() {
                return Err(Error::NotFound);
            }
            let t = next_t(&i.state);
            i.append(vec![Op::ItemSet {
                t,
                item,
                field: field.to_owned(),
                value,
            }])
        })
    }

    /// Verifies `old` against the on-disk header and re-wraps this vault's slot under `new`.
    /// Salt and KDF parameters are shared by all slots and stay as they are (crypto §6.7), so
    /// `_params` is ignored and a duress password stays valid. Fails with `PasswordInUse` if
    /// `new` opens another vault and with `DuressEqualsPassword` for the duress password.
    /// In the main vault this also removes Face ID and PIN unlock; the app deletes their
    /// device keys.
    pub fn change_password(&self, old: &str, new: &str, _params: KdfParams) -> Result<()> {
        self.with_mut(|i| {
            i.check_password(old)?;
            i.refresh_header();
            let before = i.unit_hash();
            let h = header::change_password(&i.header, &i.vk, i.slot, new)?;
            i.write_header(h)?;
            // From here on nothing fails: the new password is in effect (crypto §6.5).
            i.record_slot(before.into_iter().collect(), None);
            if i.slot == MAIN_SLOT {
                let _ = biometric::remove(&i.store, Kind::Biometric);
                let _ = biometric::remove_pin(&i.store);
            }
            Ok(())
        })
    }

    /// Checks `password` against the on-disk header and the open vault key.
    /// The duress password and wrong passwords both fail with `WrongPassword`.
    pub fn verify_password(&self, password: &str) -> Result<()> {
        self.with(|i| i.check_password(password))
    }

    /// Needs the master password (crypto §6.6).
    pub fn set_duress(&self, password: &str, duress_password: &str) -> Result<()> {
        self.with_mut(|i| {
            i.main_only()?;
            i.check_password(password)?;
            i.refresh_header();
            let before = i.unit_hash();
            let (h, mk) = header::set_duress_keyed(&i.header, &i.vk, duress_password)?;
            let order = purge::build(&i.vk, &i.vault_id());
            let sealed = purge::seal(&order, &mk, &i.vault_id())?;
            i.write_header(h)?;
            // From here on nothing fails: the duress password is in effect.
            i.record_slot(before.into_iter().collect(), Some((true, Some(sealed))));
            i.store_purge();
            i.set_duress_flag(true);
            Ok(())
        })
    }

    /// True if the duress password reaches the other devices and the storage (crypto §7.1);
    /// false for one set by a version that could not do that.
    pub fn is_duress_everywhere(&self) -> bool {
        self.guard().as_ref().is_some_and(|i| {
            i.duress_enabled && link_ops::Facts::from_chains(&i.chains).purge.is_some()
        })
    }

    /// Needs the master password (crypto §6.6).
    pub fn disable_duress(&self, password: &str) -> Result<()> {
        self.with_mut(|i| {
            i.main_only()?;
            i.check_password(password)?;
            i.refresh_header();
            let before = i.unit_hash();
            let h = header::disable_duress(&i.header, &i.vk)?;
            i.write_header(h)?;
            i.record_slot(before.into_iter().collect(), Some((false, None)));
            i.store_purge();
            i.set_duress_flag(false);
            Ok(())
        })
    }

    /// Permanently destroys the vault on this device after verifying `password` against the
    /// on-disk header. In the main vault this is duress shredding without a new vault and
    /// removes every vault of the file set; in a sub vault only that vault is removed (its
    /// slot first, back to its filler so the main vault can reuse it, then its local state and
    /// objects). The handle is locked afterwards. A wrong password deletes nothing.
    pub fn erase(&self, password: &str) -> Result<()> {
        let mut g = self.guard();
        let i = g.as_mut().ok_or(Error::Locked)?;
        if i.read_only {
            return Err(Error::ReadOnly);
        }
        i.check_password(password)?;
        let store = i.store.clone();
        if i.slot == MAIN_SLOT {
            // Drop the keys first so nothing stays usable even if shredding fails midway.
            *g = None;
            return shred(&store);
        }
        // Sub vault: overwriting the slot is the crypto-shredding step (crypto §6.7).
        let h = header::clear_vault(&read_header(&store)?, &i.vk, i.slot, i.free_seed.as_deref())?;
        i.write_header(h)?;
        write_random_state(&store, i.slot)?;
        let (vk, vault_id, foreign) = (
            VaultKey::from_bytes(*i.vk.as_bytes()),
            i.vault_id(),
            i.foreign.clone(),
        );
        *g = None;
        for id in store.list_objects()? {
            if !foreign.contains(&id)
                && matches!(jrnl::owner(&store, &vk, vault_id, &id), Owner::Own(_))
            {
                link_state::enqueue(&store, [id]);
                // Best effort: the key is gone, leftovers are unreadable.
                let _ = store.delete_object(&id);
            }
        }
        Ok(())
    }

    /// True for the main vault (slot 0), false in the Inner Enclave; false once locked.
    pub fn is_main_vault(&self) -> bool {
        self.guard().as_ref().is_some_and(|i| i.slot == MAIN_SLOT)
    }

    /// Header slot of this vault: 0 main vault, 1 or 2 an Inner Enclave; None once locked.
    pub fn slot(&self) -> Option<u8> {
        self.guard().as_ref().map(|i| i.slot)
    }

    /// Creates an Inner Enclave from the main vault in the lowest free slot (crypto §6.7.1)
    /// and returns its slot and recovery key. `password` is the master password of the main
    /// vault, verified against the on-disk header. Never replaces an existing Inner Enclave:
    /// fails with `NoFreeSlot` if both slots are taken, and with `PasswordInUse` or
    /// `DuressEqualsPassword` if `inner_password` is already in use.
    pub fn create_inner(
        &self,
        password: &str,
        inner_password: &str,
    ) -> Result<(u8, RecoveryKeyString)> {
        self.with_mut(|i| {
            i.main_only()?;
            i.check_password(password)?;
            let on_disk = read_header(&i.store)?;
            let slot = header::free_inner_slot(&on_disk, &i.vk)?.ok_or(Error::NoFreeSlot)?;
            let (h, ivk, irk) = header::add_vault(&on_disk, &i.vk, slot, inner_password)?;
            let seed = *header::free_seed(&i.vk, &i.vault_id(), slot);
            // First segment of the new vault (vault-format §9.2): its seed and its `slot.v`,
            // so every device can delete it cleanly and reject replays of its slot.
            let unit = link_merge::unit(&h.to_bytes(), usize::from(slot));
            let old = link_merge::unit(&on_disk.to_bytes(), usize::from(slot));
            let (hash, seg_id) = write_segment(
                &i.store,
                &ivk,
                i.vault_id(),
                i.device,
                0,
                [0; 32],
                vec![
                    link_ops::vault_seed(1, &seed),
                    link_ops::slot_v(
                        1,
                        slot,
                        link_ops::unit_hash(&unit),
                        &[link_ops::unit_hash(&old)],
                    ),
                ],
            )?;
            let mut chains = Chains::new();
            chains.insert(
                i.device,
                vec![Segment {
                    device: i.device,
                    seq: 0,
                    prev: [0; 32],
                    ops: Vec::new(),
                    hash,
                }],
            );
            let mut local = LocalState::build(&chains, State::new());
            local.free_seed = Some(seed);
            // State first: a crash before the header leaves the slot free and the state unused.
            write_local_state(&i.store, &ivk, i.vault_id(), slot, &local)?;
            i.write_header(h)?;
            // The main vault cannot open the new segment.
            i.foreign.insert(seg_id);
            Ok((slot, irk.encode()))
        })
    }

    /// Deletes every Inner Enclave from the main vault, for lost passwords (crypto §6.7):
    /// slots 1..7 back to their fillers, their local states random, then every object the
    /// main vault cannot open. Works the same whether or not any exists. `password` is the
    /// master password of the main vault.
    pub fn delete_inner_vaults(&self, password: &str) -> Result<()> {
        self.with_mut(|i| {
            i.main_only()?;
            i.check_password(password)?;
            let h = header::clear_sub_vaults(&read_header(&i.store)?, &i.vk)?;
            i.write_header(h)?;
            for slot in 1..header::SLOT_COUNT as u8 {
                write_random_state(&i.store, slot)?;
            }
            let keep = referenced_objects(&i.state);
            for id in i.store.list_objects()? {
                if keep.contains(&id) || i.segments.contains(&id) {
                    continue;
                }
                if jrnl::owner(&i.store, &i.vk, i.vault_id(), &id) == Owner::Foreign {
                    link_state::enqueue(&i.store, [id]);
                    // Best effort: the keys are gone, leftovers are unreadable.
                    let _ = i.store.delete_object(&id);
                }
            }
            i.foreign.clear();
            i.persist_local();
            Ok(())
        })
    }

    /// Whether a duress password is set; false once locked.
    pub fn is_duress_enabled(&self) -> bool {
        self.guard().as_ref().is_some_and(|i| i.duress_enabled)
    }

    /// Creates or replaces the biometric slot for `bio_key`. `boot_time` and `now` are
    /// Unix seconds supplied by the caller; the slot is valid for 7 days from `now`.
    /// Needs the master password (crypto §6.6).
    pub fn enable_biometric(
        &self,
        password: &str,
        bio_key: &BioKey,
        boot_time: u64,
        now: u64,
    ) -> Result<()> {
        self.with_mut(|i| {
            i.main_only()?;
            i.check_password(password)?;
            let slot = biometric::create(
                Kind::Biometric,
                &i.vk,
                bio_key,
                &i.vault_id(),
                boot_time,
                now,
                &mut OsRandom,
            )?;
            biometric::write(&i.store, &slot)
        })
    }

    pub fn disable_biometric(&self) -> Result<()> {
        self.with_mut(|i| {
            i.main_only()?;
            biometric::remove_biometric(&i.store)
        })
    }

    /// True if the slot file exists; false once locked.
    pub fn is_biometric_enabled(&self) -> bool {
        self.guard().as_ref().is_some_and(|i| {
            i.slot == MAIN_SLOT && biometric::slot_path(&i.store, Kind::Biometric).exists()
        })
    }

    /// Turns intruder photos on with a new key pair (crypto §12); pending photos of an older
    /// key are deleted.
    pub fn enable_intruder(&self) -> Result<()> {
        self.with_mut(|i| {
            if i.read_only {
                return Err(Error::ReadOnly);
            }
            i.main_only()?;
            intruder::enable(&i.store, &i.vk, &i.vault_id(), &mut OsRandom)
        })
    }

    /// Turns intruder photos off and deletes pending ones.
    pub fn disable_intruder(&self) -> Result<()> {
        self.with_mut(|i| {
            i.main_only()?;
            intruder::disable(&i.store)
        })
    }

    /// True if the intruder key exists; false once locked.
    pub fn is_intruder_enabled(&self) -> bool {
        self.guard()
            .as_ref()
            .is_some_and(|i| i.slot == MAIN_SLOT && intruder::is_enabled(&i.store))
    }

    /// Opens the photos taken since the last unlock, oldest first, and the number of files
    /// that did not open (deleted). The files stay until `discard_pending_intruders`.
    pub fn pending_intruders(&self) -> Result<(Vec<Pending>, u32)> {
        // Pending photos are sealed to the main vault; a sub vault leaves them alone.
        self.with_mut(|i| {
            if i.slot != MAIN_SLOT {
                return Ok((Vec::new(), 0));
            }
            intruder::open_pending(&i.store, &i.vk, &i.vault_id())
        })
    }

    /// Deletes the pending photo files, after the app imported the ones to keep.
    pub fn discard_pending_intruders(&self) -> Result<()> {
        self.with_mut(|i| {
            if i.slot != MAIN_SLOT {
                return Ok(());
            }
            intruder::delete_pending(&i.store)
        })
    }

    /// Creates or replaces the PIN slot (crypto §12). `se_secret` is the device-bound secret
    /// released by the Secure Enclave; the slot is valid for 7 days from `now`.
    /// Needs the master password (crypto §6.6).
    pub fn enable_pin(
        &self,
        password: &str,
        se_secret: &BioKey,
        pin: &str,
        boot_time: u64,
        now: u64,
    ) -> Result<()> {
        let pin = PinSecret::new(pin, &self.with(|i| Ok(i.vault_id()))?)?;
        self.enable_pin_with(password, se_secret, &pin, boot_time, now)
    }

    /// `enable_pin` with the Argon2id run done already.
    pub fn enable_pin_with(
        &self,
        password: &str,
        se_secret: &BioKey,
        pin: &PinSecret,
        boot_time: u64,
        now: u64,
    ) -> Result<()> {
        self.with_mut(|i| {
            i.main_only()?;
            i.check_password(password)?;
            let vault_id = i.vault_id();
            if pin.vault_id() != &vault_id {
                return Err(Error::InvalidInput);
            }
            let key = pin.key(se_secret);
            let slot = biometric::create(
                Kind::Pin,
                &i.vk,
                &key,
                &vault_id,
                boot_time,
                now,
                &mut OsRandom,
            )?;
            biometric::remove_pin(&i.store)?;
            biometric::write(&i.store, &slot)
        })
    }

    pub fn disable_pin(&self) -> Result<()> {
        self.with_mut(|i| {
            i.main_only()?;
            biometric::remove_pin(&i.store)
        })
    }

    /// True if a PIN slot exists, active or paused; false once locked.
    pub fn is_pin_enabled(&self) -> bool {
        self.guard()
            .as_ref()
            .is_some_and(|i| i.slot == MAIN_SLOT && Self::pin_slot_exists(i.store.root()))
    }

    /// Verifies the master password, then replaces the recovery key (crypto §6.6).
    /// The previous recovery key stops working immediately.
    pub fn rotate_recovery(&self, password: &str) -> Result<RecoveryKeyString> {
        self.with_mut(|i| {
            i.check_password(password)?;
            i.refresh_header();
            let before = i.unit_hash();
            let (h, rk) = header::rotate_recovery(&i.header, &i.vk, i.slot)?;
            i.write_header(h)?;
            // From here on nothing fails: the old key is invalid, the new one must reach the user.
            i.record_slot(before.into_iter().collect(), None);
            Ok(rk.encode())
        })
    }
}

/// Keeps `m` and `p` of the default parameters and picks `t` (from 3, capped at 32) so that
/// one derivation takes about `target_ms`. Argon2id time grows linearly with `t`, so one
/// measurement at the default `t` is enough.
pub fn kdf_calibrate(target_ms: u32) -> KdfParams {
    let mut params = KdfParams::DEFAULT;
    let start = Instant::now();
    if derive_master_key("calibration", &[0; 16], &params).is_err() {
        return params;
    }
    let per_pass = start.elapsed().as_secs_f64() / f64::from(params.t);
    if per_pass > 0.0 {
        let t = (f64::from(target_ms) / 1000.0 / per_pass).ceil();
        // Float to int saturates; the clamp keeps the result inside the accepted range.
        params.t = (t as u32).clamp(KdfParams::DEFAULT.t, CALIBRATION_MAX_T);
    }
    params
}

/// Longest prefix (in chars) that is scored; bounds the estimator's running time.
const STRENGTH_MAX_CHARS: usize = 128;

/// Common passwords and their words in the app's languages besides English, which zxcvbn lacks.
/// Each also with a 1, as its English lists have them: "word12345!" counts as weak only that way.
static COMMON_PASSWORDS: LazyLock<Vec<String>> = LazyLock::new(|| {
    include_str!("common_passwords.txt")
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .flat_map(|l| [l.to_owned(), format!("{l}1")])
        .collect()
});

/// Password strength on the zxcvbn scale, 0 (weak) to 4 (strong). Only a prefix is scored.
/// For choosing a password; unlocking never asks.
pub fn password_strength(pw: &str) -> u8 {
    let end = pw
        .char_indices()
        .nth(STRENGTH_MAX_CHARS)
        .map_or(pw.len(), |(i, _)| i);
    let common: Vec<&str> = COMMON_PASSWORDS.iter().map(String::as_str).collect();
    zxcvbn::zxcvbn(&pw[..end], &common).score().into()
}

/// One item under construction: objects are written first, `commit` makes the item visible.
/// Dropping the session without `commit` leaves unreferenced objects for the sweep.
pub struct ImportSession {
    vault: Weak<Shared>,
    store: Store,
    kind: ItemKind,
    meta: ItemMeta,
    objects: Arc<Mutex<Vec<(ObjectRole, ObjectId)>>>,
}

type Finished = Arc<Mutex<Vec<(ObjectRole, ObjectId)>>>;

fn lock_finished(f: &Finished) -> MutexGuard<'_, Vec<(ObjectRole, ObjectId)>> {
    f.lock().unwrap_or_else(PoisonError::into_inner)
}

impl ImportSession {
    /// Starts a new object; it becomes visible on disk only when `finish` succeeds.
    pub fn add_object(&mut self, role: ObjectRole) -> Result<ImportWriter> {
        if lock_finished(&self.objects).iter().any(|(r, _)| *r == role) {
            return Err(Error::Exists);
        }
        let id = rng::array::<16>(&mut OsRandom)?;
        let (slot, dest) = with_weak_mut(&self.vault, |i| {
            let dest = i.store.object_path(&id);
            let (file, tmp) = i.store.create_tmp(&dest)?;
            match write_object(file, &i.vk, i.vault_id(), id, ObjectKind::Blob) {
                Ok(enc) => {
                    let slot = Arc::new(Mutex::new(WriterSlot {
                        enc: Some(enc),
                        tmp,
                    }));
                    i.track(OpenHandle::Writer(Arc::downgrade(&slot)));
                    Ok((slot, dest))
                }
                Err(e) => {
                    let _ = fs::remove_file(&tmp);
                    Err(e)
                }
            }
        })?;
        Ok(ImportWriter {
            slot,
            dest,
            store: self.store.clone(),
            role,
            id,
            done: Arc::clone(&self.objects),
            vault: self.vault.clone(),
        })
    }

    /// Writes one journal segment with `item.add`. Requires an `original` object.
    pub fn commit(self) -> Result<ItemId> {
        let finished = lock_finished(&self.objects).clone();
        with_weak_mut(&self.vault, |i| {
            if !finished.iter().any(|(r, _)| *r == ObjectRole::Original) {
                return Err(Error::InvalidInput);
            }
            let item = ItemId(rng::array::<16>(&mut OsRandom)?);
            let objects = finished
                .iter()
                .map(|(r, o)| (r.as_str().to_owned(), *o))
                .collect();
            let t = next_t(&i.state);
            i.append(vec![Op::ItemAdd {
                t,
                item,
                kind: self.kind,
                objects,
                meta: self.meta.clone(),
            }])?;
            Ok(item)
        })
    }

    /// Deletes the objects finished so far.
    pub fn abort(self) {
        for (_, id) in lock_finished(&self.objects).iter() {
            let _ = self.store.delete_object(id);
        }
    }
}

type ReaderSlot = Mutex<Option<ObjectReader<File>>>;

/// Encryptor and temporary file of an unfinished import object.
struct WriterSlot {
    enc: Option<object::ObjectWriter<File>>,
    tmp: PathBuf,
}

impl WriterSlot {
    /// Drops the data key and removes the temporary file.
    fn discard(&mut self) {
        if self.enc.take().is_some() {
            let _ = fs::remove_file(&self.tmp);
        }
    }
}

/// Open handle that holds a data key; `lock()` revokes it (crypto §11).
enum OpenHandle {
    Reader(Weak<ReaderSlot>),
    Writer(Weak<Mutex<WriterSlot>>),
}

impl OpenHandle {
    fn is_alive(&self) -> bool {
        match self {
            Self::Reader(w) => w.strong_count() > 0,
            Self::Writer(w) => w.strong_count() > 0,
        }
    }

    /// Called with the vault guard held; handles take the same order (vault, then slot).
    fn revoke(&self) {
        match self {
            Self::Reader(w) => {
                if let Some(slot) = w.upgrade() {
                    *slot.lock().unwrap_or_else(PoisonError::into_inner) = None;
                }
            }
            Self::Writer(w) => {
                if let Some(slot) = w.upgrade() {
                    slot.lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .discard();
                }
            }
        }
    }
}

/// Reader for one object. Checks the vault state before every call; `lock()` drops its
/// data key at once, and every later call fails with `Locked`.
pub struct GuardedReader {
    reader: Arc<ReaderSlot>,
    len: u64,
    vault: Weak<Shared>,
}

impl GuardedReader {
    pub fn plaintext_len(&self) -> u64 {
        self.len
    }

    /// Runs one read while holding the vault guard.
    fn read<R>(&mut self, f: impl FnOnce(&mut ObjectReader<File>) -> Result<R>) -> Result<R> {
        let r = while_open(&self.vault, || {
            let mut g = self.reader.lock().unwrap_or_else(PoisonError::into_inner);
            f(g.as_mut().ok_or(Error::Locked)?)
        });
        if matches!(r, Err(Error::Locked)) {
            *self.reader.lock().unwrap_or_else(PoisonError::into_inner) = None;
        }
        r
    }

    pub fn read_range(&mut self, offset: u64, len: u64) -> Result<Vec<u8>> {
        self.read(|r| r.read_range(offset, len))
    }

    pub fn read_all(&mut self) -> Result<Vec<u8>> {
        self.read(ObjectReader::read_all)
    }
}

/// Streaming writer for one object. Dropping it unfinished leaves no visible file.
pub struct ImportWriter {
    slot: Arc<Mutex<WriterSlot>>,
    dest: PathBuf,
    store: Store,
    role: ObjectRole,
    id: ObjectId,
    done: Finished,
    vault: Weak<Shared>,
}

impl ImportWriter {
    /// On `Locked` the data key is dropped and the temporary file removed.
    fn slot(&self) -> MutexGuard<'_, WriterSlot> {
        self.slot.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn discard_if_locked<R>(&mut self, r: Result<R>) -> Result<R> {
        if matches!(r, Err(Error::Locked)) {
            self.slot().discard();
        }
        r
    }

    pub fn write(&mut self, data: &[u8]) -> Result<()> {
        let r = while_open(&self.vault, || {
            self.slot()
                .enc
                .as_mut()
                .ok_or(Error::InvalidInput)?
                .write_all(data)
        });
        self.discard_if_locked(r)
    }

    /// Seals the object and moves it into place atomically.
    pub fn finish(mut self) -> Result<ObjectId> {
        let r = while_open(&self.vault, || {
            let mut slot = self.slot();
            let enc = slot.enc.take().ok_or(Error::InvalidInput)?;
            let file = enc.finish()?;
            self.store.commit_tmp(file, &slot.tmp, &self.dest)
        });
        self.discard_if_locked(r)?;
        lock_finished(&self.done).push((self.role, self.id));
        Ok(self.id)
    }
}

impl Drop for ImportWriter {
    fn drop(&mut self) {
        self.slot().discard();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn password_strength_scale() {
        assert_eq!(password_strength(""), 0);
        assert!(password_strength("password1") <= 1);
        assert!(password_strength("correct horse battery staple glacier") >= 3);
        assert!(password_strength(&"é".repeat(500)) <= 4);
    }

    #[test]
    fn common_passwords_of_every_language_are_weak() {
        for pw in [
            "Passwort1234!",
            "ichliebedich123",
            "Geheim12345!",
            "Contraseña1234",
            "teamomucho123",
            "motdepasse1234",
            "Jetaime12345!",
        ] {
            assert!(password_strength(pw) < 3, "{pw}");
        }
        assert!(password_strength("abend garten wolke silber treppe") >= 3);
        let mut words = COMMON_PASSWORDS.clone();
        words.sort_unstable();
        words.dedup();
        assert_eq!(words.len(), COMMON_PASSWORDS.len(), "no word twice");
        assert!(words.iter().all(|w| *w == *w.trim().to_lowercase()));
    }

    use super::*;

    const PW: &str = "correct horse";
    const BOOT: u64 = 1_000;
    const NOW: u64 = 2_000_000;
    /// Wall clock for trash timestamps in tests, Unix ms.
    const NOW_MS: u64 = 1_800_000_000_000;

    fn meta() -> ItemMeta {
        ItemMeta {
            filename: Some("a.jpg".into()),
            imported: 1,
            ..ItemMeta::default()
        }
    }

    /// Security review 2026-12-21, L4: one changed bit in each of slots 3..7 made the next
    /// unlock of the main vault write fillers over slot 2 and destroy the second Inner Enclave.
    #[test]
    fn damaged_spare_slots_do_not_cost_an_inner_enclave() {
        let (dir, v, _) = new_vault();
        assert_eq!(v.create_inner(PW, "first inner password").unwrap().0, 1);
        assert_eq!(v.create_inner(PW, "second inner password").unwrap().0, 2);
        drop(v);
        let path = Store::new(dir.path()).header_path();
        let mut h = std::fs::read(&path).unwrap();
        for slot in 3..8 {
            h[51 + slot * 152 + 10] ^= 1;
        }
        std::fs::write(&path, &h).unwrap();
        let opened = |pw: &str| {
            matches!(
                Vault::unlock(dir.path(), pw, BOOT, NOW),
                Ok(UnlockResult::Open(_))
            )
        };
        assert!(opened(PW));
        assert!(opened("second inner password"), "slot 2 untouched");
        assert!(opened("first inner password"));
    }

    fn new_vault() -> (tempfile::TempDir, Vault, RecoveryKeyString) {
        let dir = tempfile::tempdir().unwrap();
        let (v, rk) = Vault::create(dir.path(), PW, KdfParams::DEFAULT).unwrap();
        (dir, v, rk)
    }

    fn put(role: ObjectRole, data: &[u8], s: &mut ImportSession) -> ObjectId {
        let mut w = s.add_object(role).unwrap();
        w.write(data).unwrap();
        w.finish().unwrap()
    }

    fn import(v: &Vault, orig: &[u8], thumb: &[u8]) -> ItemId {
        let mut s = v.begin_import(ItemKind::Photo, meta()).unwrap();
        put(ObjectRole::Original, orig, &mut s);
        put(ObjectRole::ThumbSmall, thumb, &mut s);
        s.commit().unwrap()
    }

    fn open(dir: &Path, pw: &str) -> Vault {
        match Vault::unlock(dir, pw, BOOT, NOW).unwrap() {
            UnlockResult::Open(v) => v,
            _ => panic!("expected Open"),
        }
    }

    /// Pool files that are blobs (object kind 0x01), without temporary files.
    fn blobs_under(dir: &Path) -> usize {
        Store::new(dir)
            .list_objects()
            .unwrap()
            .iter()
            .filter(|id| fs::read(Store::new(dir).object_path(id)).unwrap()[6] == 1)
            .count()
    }

    /// The pool file of the segment with file hash `hash`.
    fn segment_file(dir: &Path, hash: [u8; 32]) -> PathBuf {
        let s = Store::new(dir);
        s.list_objects()
            .unwrap()
            .into_iter()
            .map(|id| s.object_path(&id))
            .find(|p| {
                let d: [u8; 32] = sha2::Digest::finalize(sha2::Digest::chain_update(
                    <sha2::Sha256 as sha2::Digest>::new(),
                    fs::read(p).unwrap(),
                ))
                .into();
                d == hash
            })
            .unwrap()
    }

    fn files_under(dir: &Path) -> usize {
        let Ok(rd) = fs::read_dir(dir) else { return 0 };
        rd.map(|e| e.unwrap().path())
            .map(|p| if p.is_dir() { files_under(&p) } else { 1 })
            .sum()
    }

    const INNER_PW: &str = "inner sanctum password";

    fn sweep_now(dir: &Path, pw: &str) -> Vault {
        match Vault::unlock_with(dir, pw, BOOT, NOW, Duration::ZERO).unwrap() {
            UnlockResult::Open(v) => v,
            _ => panic!("expected Open"),
        }
    }

    fn originals(v: &Vault) -> Vec<Vec<u8>> {
        let mut out: Vec<_> = v
            .items()
            .unwrap()
            .into_iter()
            .map(|it| {
                v.open_object(it.objects[&ObjectRole::Original])
                    .unwrap()
                    .read_all()
                    .unwrap()
            })
            .collect();
        out.sort();
        out
    }

    /// Names of all files below `dir`, relative, sorted; pool files collapsed to "objects".
    fn layout(dir: &Path) -> Vec<String> {
        let mut out = vec![];
        for e in walk(dir) {
            let rel = e.strip_prefix(dir).unwrap().to_string_lossy().to_string();
            out.push(if rel.starts_with("objects/") {
                "objects".into()
            } else {
                rel
            });
        }
        out.sort();
        out.dedup();
        out
    }

    fn walk(dir: &Path) -> Vec<PathBuf> {
        let Ok(rd) = fs::read_dir(dir) else {
            return vec![];
        };
        rd.map(|e| e.unwrap().path())
            .flat_map(|p| if p.is_dir() { walk(&p) } else { vec![p] })
            .collect()
    }

    #[test]
    fn inner_enclave_lifecycle() {
        let (dir, v, _rk) = new_vault();
        import(&v, b"main photo", b"t");
        let layout_before = layout(dir.path());
        let header_len = fs::metadata(dir.path().join("vault.zev")).unwrap().len();
        let (slot, irk) = v.create_inner(PW, INNER_PW).unwrap();
        assert_eq!(slot, 1);
        assert!(v.is_main_vault());
        drop(v);
        // Nothing in the file layout or header size tells that a second vault exists.
        assert_eq!(layout(dir.path()), layout_before);
        assert_eq!(
            fs::metadata(dir.path().join("vault.zev")).unwrap().len(),
            header_len
        );
        assert_eq!(header_len, 1299);

        let inner = open(dir.path(), INNER_PW);
        assert!(!inner.is_main_vault());
        assert_eq!(inner.slot(), Some(1));
        assert!(inner.items().unwrap().is_empty());
        import(&inner, b"inner photo", b"t2");
        assert_eq!(originals(&inner), vec![b"inner photo".to_vec()]);
        drop(inner);

        // Both sweep with age zero: neither deletes the other's objects.
        let main = sweep_now(dir.path(), PW);
        assert_eq!(originals(&main), vec![b"main photo".to_vec()]);
        drop(main);
        let inner = sweep_now(dir.path(), INNER_PW);
        assert_eq!(originals(&inner), vec![b"inner photo".to_vec()]);
        assert!(!inner.is_read_only());
        drop(inner);
        let main = sweep_now(dir.path(), PW);
        assert_eq!(originals(&main), vec![b"main photo".to_vec()]);
        assert!(!main.is_read_only());
        assert_eq!(blobs_under(dir.path()), 4);
        drop(main);

        // Recovery key of the inner vault opens the inner vault.
        let r = Vault::unlock_recovery(dir.path(), &irk, BOOT, NOW).unwrap();
        assert!(!r.is_main_vault());
        assert_eq!(originals(&r), vec![b"inner photo".to_vec()]);
    }

    /// Size and change time of the eight state files say nothing about taken slots
    /// (vault-format §6.1, threat model §4.13).
    #[test]
    fn state_files_do_not_tell_which_slots_are_taken() {
        let (dir, v, _rk) = new_vault();
        for i in 0..20u8 {
            import(&v, &[i], b"t");
        }
        v.create_inner(PW, INNER_PW).unwrap();
        drop(v);
        let store = Store::new(dir.path());
        let check = |label: &str, since: std::time::SystemTime| {
            for n in 0..8u8 {
                let m = fs::metadata(store.state_path(n)).unwrap();
                if n > 0 {
                    assert_eq!(
                        m.len(),
                        crate::local::MIN_STATE_FILE as u64,
                        "{label}: size of state-{n}"
                    );
                }
                assert!(m.modified().unwrap() >= since, "{label}: time of state-{n}");
            }
        };
        let mut imported = 0u8;
        for count in [0u8, 20, 60] {
            let since = std::time::SystemTime::now();
            let inner = open(dir.path(), INNER_PW);
            while imported < count {
                import(&inner, &[0xa0, imported], b"t");
                imported += 1;
            }
            assert_eq!(inner.items().unwrap().len(), usize::from(count));
            drop(inner);
            check(&format!("inner with {count}"), since);
        }
        // The main vault writes last: still no difference between the slots.
        let since = std::time::SystemTime::now();
        let main = open(dir.path(), PW);
        import(&main, b"one more", b"t");
        drop(main);
        check("main last", since);
        // The inner vault still opens with all its items and without a rollback warning.
        let inner = open(dir.path(), INNER_PW);
        assert_eq!(inner.items().unwrap().len(), 60);
        assert!(!inner.is_read_only());
    }

    #[test]
    fn inner_enclave_is_limited_to_its_own_slot() {
        let (dir, v, _rk) = new_vault();
        v.create_inner(PW, INNER_PW).unwrap();
        v.enable_intruder().unwrap();
        drop(v);
        Vault::capture_intruder(dir.path(), NOW_MS, Attempt::Password, b"jpeg").unwrap();
        let inner = open(dir.path(), INNER_PW);
        let mo = Some(Error::MainVaultOnly);
        assert_eq!(inner.set_duress(INNER_PW, "some duress pw").err(), mo);
        assert_eq!(inner.disable_duress(INNER_PW).err(), mo);
        assert_eq!(
            inner.enable_biometric(INNER_PW, &bio(1), BOOT, NOW).err(),
            mo
        );
        assert_eq!(
            inner
                .enable_pin(INNER_PW, &bio(2), "482916", BOOT, NOW)
                .err(),
            mo
        );
        assert_eq!(inner.enable_intruder().err(), mo);
        assert_eq!(inner.disable_intruder().err(), mo);
        assert_eq!(inner.create_inner(INNER_PW, "yet another pw").err(), mo);
        assert!(!inner.is_intruder_enabled() && !inner.is_biometric_enabled());
        // Pending intruder photos belong to the main vault and stay.
        assert_eq!(inner.pending_intruders().unwrap().0.len(), 0);
        inner.discard_pending_intruders().unwrap();
        let empty = tempfile::tempdir().unwrap();
        let backup = empty.path().join("b.zenx");
        inner.export_to(&backup, |_, _| {}).unwrap();
        assert_eq!(
            inner.replace_from_backup(INNER_PW, &backup, ImportSecret::Password(INNER_PW.into())),
            Err(Error::MainVaultOnly)
        );
        drop(inner);
        let main = open(dir.path(), PW);
        assert_eq!(main.pending_intruders().unwrap().0.len(), 1);
    }

    #[test]
    fn passwords_stay_distinct() {
        let (dir, v, _rk) = new_vault();
        assert_eq!(v.create_inner(PW, PW).err(), Some(Error::PasswordInUse));
        assert_eq!(
            v.create_inner("wrong", INNER_PW).err(),
            Some(Error::WrongPassword)
        );
        v.set_duress(PW, "duress pw").unwrap();
        assert_eq!(
            v.create_inner(PW, "duress pw").err(),
            Some(Error::DuressEqualsPassword)
        );
        v.create_inner(PW, INNER_PW).unwrap();
        assert_eq!(v.set_duress(PW, INNER_PW), Err(Error::DuressEqualsPassword));
        assert_eq!(
            v.change_password(PW, INNER_PW, KdfParams::DEFAULT),
            Err(Error::PasswordInUse)
        );
        drop(v);
        let inner = open(dir.path(), INNER_PW);
        assert_eq!(
            inner.change_password(INNER_PW, PW, KdfParams::DEFAULT),
            Err(Error::PasswordInUse)
        );
        inner
            .change_password(INNER_PW, "new inner password", KdfParams::DEFAULT)
            .unwrap();
        drop(inner);
        assert!(!open(dir.path(), "new inner password").is_main_vault());
        assert!(open(dir.path(), PW).is_main_vault());
        assert!(matches!(
            Vault::unlock(dir.path(), INNER_PW, BOOT, NOW).unwrap(),
            UnlockResult::WrongPassword
        ));
    }

    #[test]
    fn erasing_the_inner_enclave_keeps_the_main_vault() {
        let (dir, v, _rk) = new_vault();
        import(&v, b"main photo", b"t");
        v.create_inner(PW, INNER_PW).unwrap();
        drop(v);
        let inner = open(dir.path(), INNER_PW);
        import(&inner, b"inner photo", b"t2");
        assert_eq!(inner.erase("wrong"), Err(Error::WrongPassword));
        let layout_before = layout(dir.path());
        inner.erase(INNER_PW).unwrap();
        assert_eq!(inner.items().err(), Some(Error::Locked));
        assert_eq!(layout(dir.path()), layout_before);
        assert!(matches!(
            Vault::unlock(dir.path(), INNER_PW, BOOT, NOW).unwrap(),
            UnlockResult::WrongPassword
        ));
        let main = sweep_now(dir.path(), PW);
        assert_eq!(originals(&main), vec![b"main photo".to_vec()]);
        assert!(!main.is_read_only());
        // Only the main vault's original and thumbnail are left.
        assert_eq!(blobs_under(dir.path()), 2);
    }

    #[test]
    fn two_inner_enclaves_never_replace_each_other() {
        let (dir, v, _rk) = new_vault();
        import(&v, b"main photo", b"t");
        assert_eq!(v.create_inner(PW, INNER_PW).unwrap().0, 1);
        let inner = open(dir.path(), INNER_PW);
        import(&inner, b"first inner", b"t2");
        drop(inner);
        assert_eq!(v.create_inner(PW, "second inner password").unwrap().0, 2);
        let objects = Store::new(dir.path()).list_objects().unwrap().len();
        // Both slots taken: nothing is overwritten or deleted.
        assert_eq!(
            v.create_inner(PW, "third inner password").err(),
            Some(Error::NoFreeSlot)
        );
        assert_eq!(
            Store::new(dir.path()).list_objects().unwrap().len(),
            objects
        );
        drop(v);
        let second = open(dir.path(), "second inner password");
        assert_eq!(second.slot(), Some(2));
        import(&second, b"second inner", b"t3");
        drop(second);

        // Erasing the first frees its slot; the second keeps its photo.
        let first = open(dir.path(), INNER_PW);
        assert_eq!(originals(&first), vec![b"first inner".to_vec()]);
        first.erase(INNER_PW).unwrap();
        let main = open(dir.path(), PW);
        assert_eq!(main.create_inner(PW, "new first password").unwrap().0, 1);
        drop(main);
        let second = sweep_now(dir.path(), "second inner password");
        assert_eq!(originals(&second), vec![b"second inner".to_vec()]);
        assert!(!second.is_read_only());
        drop(second);
        let main = sweep_now(dir.path(), PW);
        assert_eq!(originals(&main), vec![b"main photo".to_vec()]);
        assert_eq!(blobs_under(dir.path()), 4);
    }

    #[test]
    fn deleting_all_inner_enclaves_needs_no_inner_password() {
        let (dir, v, _rk) = new_vault();
        import(&v, b"main photo", b"t");
        // Works the same without any Inner Enclave.
        v.delete_inner_vaults(PW).unwrap();
        v.create_inner(PW, INNER_PW).unwrap();
        v.create_inner(PW, "second inner password").unwrap();
        drop(v);
        for (pw, data) in [(INNER_PW, b"one"), ("second inner password", b"two")] {
            let inner = open(dir.path(), pw);
            import(&inner, data, b"t2");
            assert_eq!(inner.delete_inner_vaults(pw), Err(Error::MainVaultOnly));
        }
        let main = open(dir.path(), PW);
        let layout_before = layout(dir.path());
        assert_eq!(main.delete_inner_vaults("wrong"), Err(Error::WrongPassword));
        main.delete_inner_vaults(PW).unwrap();
        assert_eq!(layout(dir.path()), layout_before);
        assert_eq!(blobs_under(dir.path()), 2);
        assert_eq!(originals(&main), vec![b"main photo".to_vec()]);
        assert_eq!(main.create_inner(PW, "fresh inner password").unwrap().0, 1);
        drop(main);
        for pw in [INNER_PW, "second inner password"] {
            assert!(matches!(
                Vault::unlock(dir.path(), pw, BOOT, NOW).unwrap(),
                UnlockResult::WrongPassword
            ));
        }
        assert!(open(dir.path(), "fresh inner password")
            .items()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn headers_without_fillers_keep_slot_one() {
        let (dir, v, _rk) = new_vault();
        v.create_inner(PW, INNER_PW).unwrap();
        drop(v);
        // 2026.12.3 builds 1–2 wrote random bytes into the unused slots.
        let path = dir.path().join("vault.zev");
        let mut b = fs::read(&path).unwrap();
        crate::rng::fill(&mut b[51 + 2 * 152..51 + 8 * 152]).unwrap();
        fs::write(&path, &b).unwrap();
        // No automatic fillers any more (security review 2026-12-21, L4): the random slots count
        // as taken, slot 1 stays.
        let main = open(dir.path(), PW);
        assert_eq!(
            main.create_inner(PW, "second inner password").err(),
            Some(Error::NoFreeSlot)
        );
        drop(main);
        assert_eq!(open(dir.path(), INNER_PW).slot(), Some(1));
    }

    #[test]
    fn duress_and_main_erase_remove_every_vault() {
        let (dir, v, _rk) = new_vault();
        v.create_inner(PW, INNER_PW).unwrap();
        v.set_duress(PW, "duress pw").unwrap();
        drop(v);
        let inner = open(dir.path(), INNER_PW);
        import(&inner, b"inner photo", b"t");
        drop(inner);
        assert!(matches!(
            Vault::unlock(dir.path(), "duress pw", BOOT, NOW).unwrap(),
            UnlockResult::Duress(_)
        ));
        assert!(matches!(
            Vault::unlock(dir.path(), INNER_PW, BOOT, NOW).unwrap(),
            UnlockResult::WrongPassword
        ));
        assert_eq!(blobs_under(dir.path()), 0);

        let (dir, v, _rk) = new_vault();
        v.create_inner(PW, INNER_PW).unwrap();
        v.erase(PW).unwrap();
        assert!(!dir.path().join("vault.zev").exists());
        assert_eq!(files_under(dir.path()), 0);
    }

    #[test]
    fn inner_export_restores_as_a_main_vault_and_main_export_excludes_it() {
        let (dir, v, _rk) = new_vault();
        import(&v, b"main photo", b"t");
        v.create_inner(PW, INNER_PW).unwrap();
        let out = tempfile::tempdir().unwrap();
        let main_file = out.path().join("main.zenx");
        v.export_to(&main_file, |_, _| {}).unwrap();
        drop(v);
        let inner = open(dir.path(), INNER_PW);
        import(&inner, b"inner photo", b"t2");
        let inner_file = out.path().join("inner.zenx");
        inner.export_to(&inner_file, |_, _| {}).unwrap();
        // Merging the inner export back into the inner vault adds nothing.
        assert_eq!(
            inner
                .import_into(&inner_file, ImportSecret::Password(INNER_PW.into()))
                .unwrap(),
            ImportOutcome::Merged {
                added_objects: 0,
                added_segments: 0
            }
        );
        // The main vault's export does not open with the inner password.
        assert_eq!(
            inner
                .import_into(&main_file, ImportSecret::Password(PW.into()))
                .err(),
            Some(Error::DifferentVault)
        );
        drop(inner);

        let a = tempfile::tempdir().unwrap();
        Vault::import_from(
            a.path(),
            &inner_file,
            ImportSecret::Password(INNER_PW.into()),
        )
        .unwrap();
        let restored = open(a.path(), INNER_PW);
        assert!(restored.is_main_vault());
        assert_eq!(originals(&restored), vec![b"inner photo".to_vec()]);
        assert!(matches!(
            Vault::unlock(a.path(), PW, BOOT, NOW).unwrap(),
            UnlockResult::WrongPassword
        ));

        let b = tempfile::tempdir().unwrap();
        Vault::import_from(b.path(), &main_file, ImportSecret::Password(PW.into())).unwrap();
        assert_eq!(originals(&open(b.path(), PW)), vec![b"main photo".to_vec()]);
        assert!(matches!(
            Vault::unlock(b.path(), INNER_PW, BOOT, NOW).unwrap(),
            UnlockResult::WrongPassword
        ));
        assert_eq!(blobs_under(b.path()), 2);
    }

    #[test]
    fn v1_vault_is_migrated_at_unlock() {
        let (dir, v, rk) = new_vault();
        import(&v, b"one", b"t");
        import(&v, b"two", b"t");
        v.set_duress(PW, "duress pw").unwrap();
        let vk = v
            .with(|i| Ok(VaultKey::from_bytes(*i.vk.as_bytes())))
            .unwrap();
        let want = originals(&v);
        drop(v);
        downgrade_to_v1(dir.path(), &vk);
        assert_eq!(
            fs::metadata(dir.path().join("vault.zev")).unwrap().len(),
            244
        );
        assert!(dir.path().join("journal").is_dir());

        let v = open(dir.path(), PW);
        assert!(!v.is_read_only());
        assert!(v.is_duress_enabled());
        assert_eq!(originals(&v), want);
        drop(v);
        assert_eq!(
            fs::metadata(dir.path().join("vault.zev")).unwrap().len(),
            1299
        );
        assert!(!dir.path().join("journal").exists());
        assert!(!dir.path().join("local/state.zeo").exists());
        for slot in 0..8 {
            assert!(dir.path().join(format!("local/state-{slot}.zeo")).is_file());
        }
        // Everything still works after the migration, including recovery and duress.
        let v = Vault::unlock_recovery(dir.path(), &rk, BOOT, NOW).unwrap();
        assert_eq!(originals(&v), want);
        v.create_inner(PW, INNER_PW).unwrap();
        drop(v);
        assert!(!open(dir.path(), INNER_PW).is_main_vault());
        assert!(matches!(
            Vault::unlock(dir.path(), "duress pw", BOOT, NOW).unwrap(),
            UnlockResult::Duress(_)
        ));
    }

    #[test]
    fn interrupted_migration_continues() {
        let (dir, v, _rk) = new_vault();
        import(&v, b"one", b"t");
        let vk = v
            .with(|i| Ok(VaultKey::from_bytes(*i.vk.as_bytes())))
            .unwrap();
        drop(v);
        downgrade_to_v1(dir.path(), &vk);
        // Step 1 done (header v2), steps 2 and 3 not.
        let store = Store::new(dir.path());
        let h = header::migrate(&read_header(&store).unwrap(), &vk).unwrap();
        fs::write(store.header_path(), h.to_bytes()).unwrap();
        let v = open(dir.path(), PW);
        assert!(!v.is_read_only());
        assert_eq!(originals(&v), vec![b"one".to_vec()]);
        assert!(!dir.path().join("journal").exists());
    }

    #[test]
    fn import_read_delete() {
        let (dir, v, _rk) = new_vault();
        assert_eq!(
            Vault::create(dir.path(), PW, KdfParams::DEFAULT).err(),
            Some(Error::Exists)
        );
        drop(v);
        let v = open(dir.path(), PW);
        assert!(v.items().unwrap().is_empty());

        let id = import(&v, b"original bytes", b"thumb bytes");
        let items = v.items().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, id);
        assert_eq!(items[0].meta.filename.as_deref(), Some("a.jpg"));
        let o = items[0].objects[&ObjectRole::Original];
        let t = items[0].objects[&ObjectRole::ThumbSmall];
        assert_eq!(
            v.open_object(o).unwrap().read_all().unwrap(),
            b"original bytes"
        );
        assert_eq!(
            v.open_object(t).unwrap().read_all().unwrap(),
            b"thumb bytes"
        );
        assert_eq!(v.open_object([9; 16]).err(), Some(Error::NotFound));

        v.set_meta(id, "filename", Value::text("b.jpg")).unwrap();
        assert_eq!(
            v.items().unwrap()[0].meta.filename.as_deref(),
            Some("b.jpg")
        );
        assert_eq!(
            v.set_meta(id, "bogus", Value::Null),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            v.set_meta(id, "width", Value::text("x")),
            Err(Error::InvalidInput)
        );

        v.delete_items(&[id]).unwrap();
        assert!(v.items().unwrap().is_empty());
        assert_eq!(v.open_object(o).err(), Some(Error::NotFound));
        assert_eq!(blobs_under(dir.path()), 0);
        assert_eq!(v.delete_items(&[id]), Err(Error::NotFound));
    }

    #[test]
    fn unfinished_writer_and_abort_leave_nothing() {
        let (dir, v, _rk) = new_vault();
        let mut s = v.begin_import(ItemKind::Photo, meta()).unwrap();
        let mut w = s.add_object(ObjectRole::Original).unwrap();
        w.write(b"partial").unwrap();
        drop(w);
        assert_eq!(files_under(&dir.path().join("objects")), 0);
        put(ObjectRole::Original, b"x", &mut s);
        assert_eq!(files_under(&dir.path().join("objects")), 1);
        assert_eq!(
            s.add_object(ObjectRole::Original).err(),
            Some(Error::Exists)
        );
        s.abort();
        assert_eq!(files_under(&dir.path().join("objects")), 0);
        let s = v.begin_import(ItemKind::Photo, meta()).unwrap();
        assert_eq!(s.commit(), Err(Error::InvalidInput));
    }

    #[test]
    fn wrong_password_and_recovery() {
        let (dir, v, rk) = new_vault();
        let id = import(&v, b"data", b"t");
        drop(v);
        assert!(matches!(
            Vault::unlock(dir.path(), "nope", BOOT, NOW).unwrap(),
            UnlockResult::WrongPassword
        ));
        let v = Vault::unlock_recovery(dir.path(), &rk, BOOT, NOW).unwrap();
        assert_eq!(v.items().unwrap()[0].id, id);
        assert_eq!(
            Vault::unlock_recovery(dir.path(), "garbage", BOOT, NOW).err(),
            Some(Error::RecoveryKeyFormat)
        );
        let empty = tempfile::tempdir().unwrap();
        assert_eq!(
            Vault::unlock(empty.path(), PW, BOOT, NOW).err(),
            Some(Error::NotAVault)
        );
    }

    #[test]
    fn duress_replaces_vault() {
        let (dir, v, _rk) = new_vault();
        import(&v, b"secret", b"t");
        v.set_duress(PW, "duress pw").unwrap();
        assert_eq!(v.set_duress(PW, PW), Err(Error::DuressEqualsPassword));
        drop(v);
        let before = fs::metadata(dir.path().join("vault.zev")).unwrap().len();

        let UnlockResult::Duress(d) = Vault::unlock(dir.path(), "duress pw", BOOT, NOW).unwrap()
        else {
            panic!("expected Duress");
        };
        assert!(d.items().unwrap().is_empty());
        assert_eq!(files_under(&dir.path().join("objects")), 0);
        assert_eq!(files_under(&dir.path().join("journal")), 0);
        assert_eq!(
            fs::metadata(dir.path().join("vault.zev")).unwrap().len(),
            before
        );
        drop(d);

        let v = open(dir.path(), "duress pw");
        assert!(v.items().unwrap().is_empty());
        drop(v);
        assert!(matches!(
            Vault::unlock(dir.path(), PW, BOOT, NOW).unwrap(),
            UnlockResult::WrongPassword
        ));
    }

    #[test]
    fn disable_duress_and_rotate_recovery() {
        let (dir, v, old_rk) = new_vault();
        v.set_duress(PW, "duress pw").unwrap();
        v.disable_duress(PW).unwrap();
        assert_eq!(v.rotate_recovery("nope").err(), Some(Error::WrongPassword));
        let rk = v.rotate_recovery(PW).unwrap();
        drop(v);
        assert!(Vault::unlock_recovery(dir.path(), &old_rk, BOOT, NOW).is_err());
        assert!(Vault::unlock_recovery(dir.path(), &rk, BOOT, NOW).is_ok());
        assert!(matches!(
            Vault::unlock(dir.path(), "duress pw", BOOT, NOW).unwrap(),
            UnlockResult::WrongPassword
        ));
    }

    #[test]
    fn locked_handle_rejects_everything() {
        let (_dir, v, _rk) = new_vault();
        let id = import(&v, b"d", b"t");
        let mut s = v.begin_import(ItemKind::Photo, meta()).unwrap();
        put(ObjectRole::Original, b"x", &mut s);
        v.lock();
        assert!(v.is_read_only());
        assert_eq!(s.commit(), Err(Error::Locked));
        assert_eq!(v.items().err(), Some(Error::Locked));
        assert_eq!(
            v.begin_import(ItemKind::Photo, meta()).err(),
            Some(Error::Locked)
        );
        assert_eq!(v.open_object([0; 16]).err(), Some(Error::Locked));
        assert_eq!(v.delete_items(&[id]), Err(Error::Locked));
        assert_eq!(v.set_meta(id, "mime", Value::Null), Err(Error::Locked));
        assert_eq!(
            v.change_password(PW, "x", KdfParams::DEFAULT),
            Err(Error::Locked)
        );
        assert_eq!(v.set_duress(PW, "d"), Err(Error::Locked));
        assert_eq!(v.disable_duress(PW), Err(Error::Locked));
        assert_eq!(v.rotate_recovery(PW).err(), Some(Error::Locked));
        v.lock();
    }

    #[test]
    fn reader_fails_after_lock() {
        let (_dir, v, _rk) = new_vault();
        import(&v, b"original bytes", b"t");
        let o = v.items().unwrap()[0].objects[&ObjectRole::Original];
        let mut r = v.open_object(o).unwrap();
        assert_eq!(r.read_range(0, 4).unwrap(), b"orig");
        v.lock();
        assert_eq!(r.plaintext_len(), 14);
        assert_eq!(r.read_range(0, 4), Err(Error::Locked));
        assert_eq!(r.read_all(), Err(Error::Locked));
        assert!(r.reader.lock().unwrap().is_none());
    }

    #[test]
    fn lock_revokes_open_handles_without_further_calls() {
        let (_dir, v, _rk) = new_vault();
        import(&v, b"original bytes", b"t");
        let o = v.items().unwrap()[0].objects[&ObjectRole::Original];
        let r = v.open_object(o).unwrap();
        let mut s = v.begin_import(ItemKind::Photo, meta()).unwrap();
        let mut w = s.add_object(ObjectRole::Original).unwrap();
        w.write(b"partial").unwrap();
        let tmp = w.slot().tmp.clone();
        assert!(tmp.exists());
        v.lock();
        // Keys and buffers are gone at lock time, not at the next call or drop.
        assert!(r.reader.lock().unwrap().is_none());
        assert!(w.slot().enc.is_none());
        assert!(!tmp.exists());
    }

    #[test]
    fn writer_fails_after_lock() {
        let (dir, v, _rk) = new_vault();
        let mut s = v.begin_import(ItemKind::Photo, meta()).unwrap();
        let mut w = s.add_object(ObjectRole::Original).unwrap();
        w.write(b"partial").unwrap();
        v.lock();
        assert_eq!(w.write(b"more"), Err(Error::Locked));
        assert!(w.slot().enc.is_none());
        assert_eq!(w.finish(), Err(Error::Locked));
        assert_eq!(files_under(&dir.path().join("objects")), 0);

        let (_dir, v, _rk) = new_vault();
        let mut s = v.begin_import(ItemKind::Photo, meta()).unwrap();
        let w = s.add_object(ObjectRole::Original).unwrap();
        v.lock();
        assert_eq!(w.finish(), Err(Error::Locked));
        assert_eq!(
            s.add_object(ObjectRole::ThumbSmall).err(),
            Some(Error::Locked)
        );
    }

    #[test]
    fn session_commit_fails_after_lock() {
        let (_dir, v, _rk) = new_vault();
        let mut s = v.begin_import(ItemKind::Photo, meta()).unwrap();
        put(ObjectRole::Original, b"x", &mut s);
        v.lock();
        assert_eq!(s.commit(), Err(Error::Locked));
    }

    #[test]
    fn lock_waits_for_in_flight_operation() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (_dir, v, _rk) = new_vault();
        let weak = Arc::downgrade(&v.inner);
        let done = AtomicBool::new(false);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|sc| {
            sc.spawn(|| {
                while_open(&weak, || {
                    tx.send(()).unwrap();
                    std::thread::sleep(Duration::from_millis(200));
                    done.store(true, Ordering::SeqCst);
                    Ok(())
                })
                .unwrap();
            });
            rx.recv().unwrap();
            v.lock();
            assert!(done.load(Ordering::SeqCst));
            assert_eq!(while_open(&weak, || Ok(())), Err(Error::Locked));
        });
    }

    #[test]
    fn dropped_vault_counts_as_locked() {
        let (_dir, v, _rk) = new_vault();
        let id = import(&v, b"d", b"t");
        let o = v
            .items()
            .unwrap()
            .into_iter()
            .find(|i| i.id == id)
            .unwrap()
            .objects[&ObjectRole::Original];
        let mut r = v.open_object(o).unwrap();
        let mut s = v.begin_import(ItemKind::Photo, meta()).unwrap();
        put(ObjectRole::Original, b"x", &mut s);
        drop(v);
        assert_eq!(r.read_all(), Err(Error::Locked));
        assert_eq!(s.commit(), Err(Error::Locked));
    }

    #[test]
    fn crash_leftovers_are_recovered() {
        let (dir, v, _rk) = new_vault();
        let keep = import(&v, b"kept", b"t");
        // Crash before commit: objects written, no segment.
        let mut s = v.begin_import(ItemKind::Photo, meta()).unwrap();
        put(ObjectRole::Original, b"orphan", &mut s);
        drop(s);
        drop(v);
        // Crash during an atomic write.
        fs::write(dir.path().join(".vault.zev.tmp-0123456789abcdef"), b"x").unwrap();
        let shard = dir.path().join("objects/ab");
        fs::create_dir_all(&shard).unwrap();
        let tmp = shard.join(".x.zeo.tmp-0123456789abcdef");
        fs::write(&tmp, b"x").unwrap();
        assert_eq!(blobs_under(dir.path()), 3);

        let v = open(dir.path(), PW);
        assert!(!tmp.exists());
        assert!(!dir.path().join(".vault.zev.tmp-0123456789abcdef").exists());
        assert_eq!(blobs_under(dir.path()), 3);
        assert_eq!(v.items().unwrap()[0].id, keep);
        drop(v);

        let UnlockResult::Open(v) =
            Vault::unlock_with(dir.path(), PW, BOOT, NOW, Duration::ZERO).unwrap()
        else {
            panic!("expected Open");
        };
        assert_eq!(blobs_under(dir.path()), 2);
        assert_eq!(v.items().unwrap().len(), 1);
    }

    #[test]
    fn deleted_newest_segment_opens_read_only() {
        let (dir, v, _rk) = new_vault();
        let first = import(&v, b"one", b"t");
        import(&v, b"two", b"t");
        let hash = v
            .with(|i| Ok(i.chains.values().next().unwrap()[1].hash))
            .unwrap();
        drop(v);
        fs::remove_file(segment_file(dir.path(), hash)).unwrap();

        let v = open(dir.path(), PW);
        assert!(v.is_read_only());
        let items = v.items().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, first);
        assert_eq!(v.delete_items(&[first]), Err(Error::ReadOnly));
        assert_eq!(
            v.begin_import(ItemKind::Photo, meta()).err(),
            Some(Error::ReadOnly)
        );
        assert_eq!(v.rotate_recovery(PW).err(), Some(Error::ReadOnly));
    }

    /// Once the header is written the change has happened: a journal that cannot be written
    /// (full disk) must not turn it into an error.
    #[cfg(unix)]
    #[test]
    fn header_changes_succeed_when_the_journal_cannot_be_written() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, v, _rk) = new_vault();
        let id = import(&v, b"one", b"t");
        let objects = dir.path().join("objects");
        let set_mode = |mode: u32| {
            let mut dirs = vec![objects.clone()];
            dirs.extend(
                fs::read_dir(&objects)
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .filter(|p| p.is_dir()),
            );
            for d in dirs {
                fs::set_permissions(&d, fs::Permissions::from_mode(mode)).unwrap();
            }
        };
        set_mode(0o555);
        // The injection works: an ordinary commit fails.
        assert!(v.delete_items(&[id]).is_err());
        let rk = v.rotate_recovery(PW);
        let duress = v.set_duress(PW, "duress password");
        let changed = v.change_password(PW, "new password", KdfParams::DEFAULT);
        set_mode(0o755);
        let rk = rk.unwrap();
        duress.unwrap();
        changed.unwrap();
        assert!(v.is_duress_enabled());
        drop(v);
        // The new recovery key and the new password open the vault.
        drop(Vault::unlock_recovery(dir.path(), &rk, BOOT, NOW).unwrap());
        assert!(open(dir.path(), "new password").is_duress_enabled());
    }

    /// A planted link state, or a real one with a swapped device id, does not switch the
    /// rollback detection to trust on first use (crypto §6.8.3).
    #[test]
    fn planted_or_moved_link_state_keeps_rollback_detection() {
        use crate::link::state::{self as ls, LinkState, Status};
        ls::set_device_key([0x42; 32]);
        for case in ["plain file", "swapped device id"] {
            let (dir, v, _rk) = new_vault();
            import(&v, b"one", b"t");
            import(&v, b"two", b"t");
            let (hash, vault_id) = v
                .with(|i| Ok((i.chains.values().next().unwrap()[1].hash, i.vault_id())))
                .unwrap();
            drop(v);
            let store = Store::new(dir.path());
            fs::remove_file(segment_file(dir.path(), hash)).unwrap();
            fs::remove_file(store.state_path(0)).unwrap();
            let on = LinkState::new(Status::Active, [1; 32], vault_id);
            if case == "plain file" {
                fs::write(store.local_dir().join("link.zes"), on.encode().unwrap()).unwrap();
            } else {
                ls::write(&store, &on).unwrap();
                fs::write(store.local_dir().join("device.id"), [0x5a; 16]).unwrap();
            }
            let v = open(dir.path(), PW);
            assert!(v.is_read_only(), "{case}");
            assert_eq!(v.items().unwrap().len(), 1, "{case}");
        }
    }

    #[test]
    fn deleted_or_swapped_local_state_opens_read_only() {
        let (dir, v, _rk) = new_vault();
        let id = import(&v, b"one", b"t");
        drop(v);
        let state = dir.path().join("local").join("state-0.zeo");

        fs::remove_file(&state).unwrap();
        let v = open(dir.path(), PW);
        assert!(v.is_read_only());
        drop(v);

        // Another blob of this vault in place of the state does not parse as state.
        let o = Store::new(dir.path()).list_objects().unwrap()[0];
        fs::copy(Store::new(dir.path()).object_path(&o), &state).unwrap();
        let v = open(dir.path(), PW);
        assert!(v.is_read_only());
        assert_eq!(v.items().unwrap()[0].id, id);

        // Only the master password ends read-only mode.
        assert_eq!(v.accept_current_state("wrong"), Err(Error::WrongPassword));
        assert!(v.is_read_only());
        v.accept_current_state(PW).unwrap();
        assert!(!v.is_read_only());
        drop(v);
        assert!(!open(dir.path(), PW).is_read_only());
    }

    #[test]
    fn empty_vault_without_state_is_writable() {
        let (dir, v, _rk) = new_vault();
        drop(v);
        fs::remove_file(dir.path().join("local").join("state-0.zeo")).unwrap();
        assert!(!open(dir.path(), PW).is_read_only());
    }

    #[test]
    fn unlock_path_changes_need_the_master_password() {
        let (dir, v, _rk) = new_vault();
        let header = fs::read(dir.path().join("vault.zev")).unwrap();
        for r in [
            v.set_duress("wrong", "duress password 1"),
            v.disable_duress("wrong"),
            v.enable_pin("wrong", &bio(2), "482916", BOOT, NOW),
            v.enable_biometric("wrong", &bio(1), BOOT, NOW),
        ] {
            assert_eq!(r, Err(Error::WrongPassword));
        }
        assert_eq!(fs::read(dir.path().join("vault.zev")).unwrap(), header);
        assert!(!v.is_pin_enabled());
        assert!(!v.is_biometric_enabled());
        assert!(!v.is_duress_enabled());
        v.set_duress(PW, "duress password 1").unwrap();
        assert_eq!(
            v.disable_duress("duress password 1"),
            Err(Error::WrongPassword)
        );
        assert!(v.is_duress_enabled());
        v.disable_duress(PW).unwrap();
        assert!(!v.is_duress_enabled());
    }

    #[test]
    fn change_password_removes_quick_unlock() {
        let (dir, v, _rk) = new_vault();
        v.enable_biometric(PW, &bio(1), BOOT, NOW).unwrap();
        v.enable_pin(PW, &bio(2), "482916", BOOT, NOW).unwrap();
        Vault::pause_pin_slot(dir.path()).unwrap();
        v.change_password(PW, "new pw", KdfParams::DEFAULT).unwrap();
        assert!(!v.is_biometric_enabled());
        assert!(!v.is_pin_enabled());
        assert!(!Vault::pin_slot_exists(dir.path()));
    }

    #[test]
    fn change_password_keeps_data() {
        let (dir, v, rk) = new_vault();
        let id = import(&v, b"data", b"t");
        assert_eq!(
            v.change_password("wrong", "new pw", KdfParams::DEFAULT),
            Err(Error::WrongPassword)
        );
        v.change_password(PW, "new pw", KdfParams::DEFAULT).unwrap();
        drop(v);
        let v = open(dir.path(), "new pw");
        let o = v.items().unwrap()[0].objects[&ObjectRole::Original];
        assert_eq!(v.items().unwrap()[0].id, id);
        assert_eq!(v.open_object(o).unwrap().read_all().unwrap(), b"data");
        drop(v);
        assert!(matches!(
            Vault::unlock(dir.path(), PW, BOOT, NOW).unwrap(),
            UnlockResult::WrongPassword
        ));
        assert!(Vault::unlock_recovery(dir.path(), &rk, BOOT, NOW).is_ok());
    }

    #[test]
    fn calibrate_returns_valid_params() {
        let p = kdf_calibrate(0);
        assert_eq!((p.m_kib, p.t, p.p), (65_536, 3, 4));
        let p = kdf_calibrate(u32::MAX);
        assert_eq!((p.m_kib, p.t, p.p), (65_536, 32, 4));
        assert!(kdf_calibrate(800).validate().is_ok());
    }

    fn bio(b: u8) -> BioKey {
        BioKey::from_bytes([b; 32])
    }

    fn slot_file(dir: &Path) -> PathBuf {
        dir.join("local").join("biometric.zes")
    }

    #[test]
    fn biometric_enable_and_unlock() {
        let (dir, v, _rk) = new_vault();
        let id = import(&v, b"data", b"t");
        assert!(!v.is_biometric_enabled());
        assert!(!Vault::biometric_slot_exists(dir.path()));
        v.enable_biometric(PW, &bio(1), BOOT, NOW).unwrap();
        assert!(v.is_biometric_enabled());
        assert!(Vault::biometric_slot_exists(dir.path()));
        drop(v);

        let v = Vault::unlock_biometric(dir.path(), &bio(1), BOOT, NOW + 10).unwrap();
        assert_eq!(v.items().unwrap()[0].id, id);
        assert!(!v.is_read_only());
        // Slot validity is not extended by a biometric unlock.
        let slot =
            biometric::Slot::parse(Kind::Biometric, &fs::read(slot_file(dir.path())).unwrap())
                .unwrap();
        assert_eq!(slot.expires_at, NOW + biometric::VALIDITY_SECS);
    }

    #[test]
    fn biometric_rejects_wrong_key_and_missing_slot() {
        let (dir, v, _rk) = new_vault();
        assert_eq!(
            Vault::unlock_biometric(dir.path(), &bio(1), BOOT, NOW).err(),
            Some(Error::BiometricInvalid)
        );
        v.enable_biometric(PW, &bio(1), BOOT, NOW).unwrap();
        assert_eq!(
            Vault::unlock_biometric(dir.path(), &bio(2), BOOT, NOW).err(),
            Some(Error::BiometricInvalid)
        );
    }

    #[test]
    fn biometric_rejects_tampered_slot() {
        let (dir, v, _rk) = new_vault();
        v.enable_biometric(PW, &bio(1), BOOT, NOW).unwrap();
        let path = slot_file(dir.path());
        let good = fs::read(&path).unwrap();
        assert_eq!(good.len(), 114);
        // Every byte matters: magic, version, nonce, wrapped key, policy block, MAC.
        for at in [0, 5, 8, 30, 66, 74, 82, 113] {
            let mut bad = good.clone();
            bad[at] ^= 1;
            fs::write(&path, &bad).unwrap();
            assert_eq!(
                Vault::unlock_biometric(dir.path(), &bio(1), BOOT, NOW).err(),
                Some(Error::BiometricInvalid),
                "byte {at}"
            );
        }
        // Extended policy (later expiry) with the old MAC.
        let mut bad = good.clone();
        bad[74..82].copy_from_slice(&u64::MAX.to_be_bytes());
        fs::write(&path, &bad).unwrap();
        assert_eq!(
            Vault::unlock_biometric(dir.path(), &bio(1), BOOT, NOW).err(),
            Some(Error::BiometricInvalid)
        );
        // Truncated and extended files.
        fs::write(&path, &good[..113]).unwrap();
        assert!(Vault::unlock_biometric(dir.path(), &bio(1), BOOT, NOW).is_err());
        let mut long = good.clone();
        long.push(0);
        fs::write(&path, &long).unwrap();
        assert!(Vault::unlock_biometric(dir.path(), &bio(1), BOOT, NOW).is_err());
        fs::write(&path, &good).unwrap();
        assert!(Vault::unlock_biometric(dir.path(), &bio(1), BOOT, NOW).is_ok());
    }

    #[test]
    fn biometric_expires_by_time_and_boot() {
        let (dir, v, _rk) = new_vault();
        v.enable_biometric(PW, &bio(1), BOOT, NOW).unwrap();
        let exp = NOW + biometric::VALIDITY_SECS;
        assert!(Vault::unlock_biometric(dir.path(), &bio(1), BOOT, exp - 1).is_ok());
        assert_eq!(
            Vault::unlock_biometric(dir.path(), &bio(1), BOOT, exp).err(),
            Some(Error::BiometricExpired)
        );
        assert_eq!(
            Vault::unlock_biometric(dir.path(), &bio(1), BOOT + 1, NOW).err(),
            Some(Error::BiometricExpired)
        );
    }

    #[test]
    fn expiry_hint_matches_the_unlock_check() {
        let pin = "482916";
        let (dir, v, _rk) = new_vault();
        assert!(!Vault::biometric_slot_expired(dir.path(), BOOT, NOW));
        assert!(!Vault::pin_slot_expired(dir.path(), BOOT, NOW));
        v.enable_biometric(PW, &bio(1), BOOT, NOW).unwrap();
        v.enable_pin(PW, &bio(2), pin, BOOT, NOW).unwrap();
        drop(v);
        let exp = NOW + biometric::VALIDITY_SECS;
        assert_eq!(biometric::VALIDITY_SECS, 7 * 24 * 60 * 60);
        // (boot, now, expired)
        for (boot, now, expired) in [
            (BOOT, exp - 1, false),
            (BOOT, exp, true),
            (BOOT + 1, NOW, true),
        ] {
            assert_eq!(
                Vault::biometric_slot_expired(dir.path(), boot, now),
                expired
            );
            assert_eq!(Vault::pin_slot_expired(dir.path(), boot, now), expired);
            assert_eq!(
                Vault::unlock_biometric(dir.path(), &bio(1), boot, now).err()
                    == Some(Error::BiometricExpired),
                expired
            );
        }
        // The PIN check agrees.
        assert_eq!(
            Vault::unlock_pin(dir.path(), &bio(2), pin, BOOT, exp).err(),
            Some(Error::PinExpired)
        );
        // A paused slot is not active: the hint stays quiet, the lock screen shows it as paused.
        Vault::pause_after_wrong_pin(dir.path()).unwrap();
        assert!(!Vault::biometric_slot_expired(dir.path(), BOOT + 1, NOW));
        assert!(!Vault::pin_slot_expired(dir.path(), BOOT + 1, NOW));
        // A password unlock refreshes both.
        let later = exp + 10;
        drop(Vault::unlock(dir.path(), PW, BOOT + 1, later).unwrap());
        assert!(!Vault::biometric_slot_expired(dir.path(), BOOT + 1, later));
        assert!(!Vault::pin_slot_expired(dir.path(), BOOT + 1, later));
    }

    #[test]
    fn password_and_recovery_unlock_refresh_the_slot() {
        let (dir, v, rk) = new_vault();
        v.enable_biometric(PW, &bio(1), BOOT, NOW).unwrap();
        drop(v);
        let later = NOW + biometric::VALIDITY_SECS + 5;
        assert_eq!(
            Vault::unlock_biometric(dir.path(), &bio(1), BOOT, later).err(),
            Some(Error::BiometricExpired)
        );
        drop(Vault::unlock(dir.path(), PW, BOOT, later).unwrap());
        assert!(Vault::unlock_biometric(dir.path(), &bio(1), BOOT, later + 1).is_ok());

        // New boot: expired until the next password unlock, recovery works too.
        assert_eq!(
            Vault::unlock_biometric(dir.path(), &bio(1), BOOT + 7, later).err(),
            Some(Error::BiometricExpired)
        );
        drop(Vault::unlock_recovery(dir.path(), &rk, BOOT + 7, later).unwrap());
        assert!(Vault::unlock_biometric(dir.path(), &bio(1), BOOT + 7, later).is_ok());
    }

    #[test]
    fn password_unlock_removes_a_corrupt_slot() {
        let (dir, v, _rk) = new_vault();
        v.enable_biometric(PW, &bio(1), BOOT, NOW).unwrap();
        drop(v);
        fs::write(slot_file(dir.path()), b"junk").unwrap();
        drop(open(dir.path(), PW));
        assert!(!Vault::biometric_slot_exists(dir.path()));
    }

    #[test]
    fn biometric_disable_removes_slot() {
        let (dir, v, _rk) = new_vault();
        v.enable_biometric(PW, &bio(1), BOOT, NOW).unwrap();
        v.disable_biometric().unwrap();
        v.disable_biometric().unwrap();
        assert!(!v.is_biometric_enabled());
        assert_eq!(
            Vault::unlock_biometric(dir.path(), &bio(1), BOOT, NOW).err(),
            Some(Error::BiometricInvalid)
        );
        v.enable_biometric(PW, &bio(1), BOOT, NOW).unwrap();
        Vault::remove_biometric_slot(dir.path()).unwrap();
        assert!(!v.is_biometric_enabled());
        v.lock();
        assert!(!v.is_biometric_enabled());
        assert_eq!(
            v.enable_biometric(PW, &bio(1), BOOT, NOW),
            Err(Error::Locked)
        );
    }

    #[test]
    fn duress_unlock_removes_biometric_slot() {
        let (dir, v, _rk) = new_vault();
        v.set_duress(PW, "duress pw").unwrap();
        v.enable_biometric(PW, &bio(1), BOOT, NOW).unwrap();
        drop(v);
        let UnlockResult::Duress(d) = Vault::unlock(dir.path(), "duress pw", BOOT, NOW).unwrap()
        else {
            panic!("expected Duress");
        };
        assert!(!Vault::biometric_slot_exists(dir.path()));
        assert!(!d.is_duress_enabled());
        assert_eq!(
            Vault::unlock_biometric(dir.path(), &bio(1), BOOT, NOW).err(),
            Some(Error::BiometricInvalid)
        );
    }

    const PIN: &str = "482916";

    fn pin_file(dir: &Path) -> PathBuf {
        dir.join("local").join("pin.zes")
    }

    #[test]
    fn pin_enable_and_unlock() {
        let (dir, v, _rk) = new_vault();
        assert!(!v.is_pin_enabled());
        v.enable_pin(PW, &bio(2), PIN, BOOT, NOW).unwrap();
        assert!(v.is_pin_enabled());
        drop(v);
        assert!(Vault::pin_slot_exists(dir.path()));
        let v = Vault::unlock_pin(dir.path(), &bio(2), PIN, BOOT, NOW).unwrap();
        assert!(v.is_pin_enabled());
        drop(v);
        // A successful attempt keeps the slot for the next unlock.
        assert!(Vault::unlock_pin(dir.path(), &bio(2), PIN, BOOT, NOW).is_ok());
    }

    #[test]
    fn wrong_pin_pauses_until_the_master_password() {
        let (dir, v, _rk) = new_vault();
        v.enable_pin(PW, &bio(2), PIN, BOOT, NOW).unwrap();
        drop(v);
        assert_eq!(
            Vault::unlock_pin(dir.path(), &bio(2), "000000", BOOT, NOW).err(),
            Some(Error::PinInvalid)
        );
        assert!(Vault::pin_slot_exists(dir.path()));
        assert!(Vault::pin_slot_paused(dir.path()));
        // Paused: even the right PIN gets no second attempt.
        assert_eq!(
            Vault::unlock_pin(dir.path(), &bio(2), PIN, BOOT, NOW).err(),
            Some(Error::PinInvalid)
        );
        let UnlockResult::Open(v) = Vault::unlock(dir.path(), PW, BOOT, NOW).unwrap() else {
            panic!("expected Open");
        };
        assert!(v.is_pin_enabled());
        drop(v);
        assert!(!Vault::pin_slot_paused(dir.path()));
        assert!(Vault::unlock_pin(dir.path(), &bio(2), PIN, BOOT, NOW).is_ok());
    }

    #[test]
    fn concurrent_pin_attempts_get_one_guess() {
        let (dir, v, _rk) = new_vault();
        v.enable_pin(PW, &bio(2), PIN, BOOT, NOW).unwrap();
        drop(v);
        // Both with the right PIN, the Argon2id run done before: only one may open the vault.
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let results = [0, 1]
            .map(|_| {
                let (root, barrier) = (dir.path().to_path_buf(), barrier.clone());
                let pin = Vault::pin_secret(&root, PIN).unwrap();
                std::thread::spawn(move || {
                    barrier.wait();
                    Vault::unlock_pin_with(&root, &bio(2), &pin, BOOT, NOW).err()
                })
            })
            .map(|h| h.join().unwrap());
        assert_eq!(results.iter().filter(|e| e.is_none()).count(), 1);
        assert!(results.contains(&Some(Error::PinInvalid)));
    }

    #[test]
    fn manual_pause_and_recovery_unlock_resume() {
        let (dir, v, rk) = new_vault();
        v.enable_pin(PW, &bio(2), PIN, BOOT, NOW).unwrap();
        drop(v);
        Vault::pause_pin_slot(dir.path()).unwrap();
        assert!(Vault::pin_slot_paused(dir.path()));
        assert_eq!(
            Vault::unlock_pin(dir.path(), &bio(2), PIN, BOOT, NOW).err(),
            Some(Error::PinInvalid)
        );
        drop(Vault::unlock_recovery(dir.path(), &rk, BOOT, NOW).unwrap());
        assert!(Vault::unlock_pin(dir.path(), &bio(2), PIN, BOOT, NOW).is_ok());
        Vault::remove_pin_slot(dir.path()).unwrap();
        assert!(!Vault::pin_slot_exists(dir.path()));
    }

    #[test]
    fn wrong_se_secret_pauses_the_pin_slot() {
        let (dir, v, _rk) = new_vault();
        v.enable_pin(PW, &bio(2), PIN, BOOT, NOW).unwrap();
        drop(v);
        assert_eq!(
            Vault::unlock_pin(dir.path(), &bio(3), PIN, BOOT, NOW).err(),
            Some(Error::PinInvalid)
        );
        assert!(Vault::pin_slot_paused(dir.path()));
    }

    #[test]
    fn malformed_pin_is_rejected_without_using_the_attempt() {
        let (dir, v, _rk) = new_vault();
        assert_eq!(
            v.enable_pin(PW, &bio(2), "12345", BOOT, NOW).err(),
            Some(Error::InvalidInput)
        );
        v.enable_pin(PW, &bio(2), PIN, BOOT, NOW).unwrap();
        drop(v);
        for bad in ["12345", "1234567", "12345a", "١٢٣٤٥٦", ""] {
            assert_eq!(
                Vault::unlock_pin(dir.path(), &bio(2), bad, BOOT, NOW).err(),
                Some(Error::InvalidInput)
            );
        }
        assert!(Vault::unlock_pin(dir.path(), &bio(2), PIN, BOOT, NOW).is_ok());
    }

    #[test]
    fn pin_expires_by_time_and_boot_and_password_unlock_refreshes() {
        let (dir, v, _rk) = new_vault();
        v.enable_pin(PW, &bio(2), PIN, BOOT, NOW).unwrap();
        drop(v);
        let exp = NOW + biometric::VALIDITY_SECS;
        assert_eq!(
            Vault::unlock_pin(dir.path(), &bio(2), PIN, BOOT + 1, NOW).err(),
            Some(Error::PinExpired)
        );
        // The right PIN after a reboot keeps the slot for after the next password unlock.
        assert!(Vault::pin_slot_exists(dir.path()));
        assert_eq!(
            Vault::unlock_pin(dir.path(), &bio(2), PIN, BOOT, exp).err(),
            Some(Error::PinExpired)
        );
        assert!(Vault::pin_slot_exists(dir.path()));
        // A wrong PIN on an expired slot still pauses it.
        let (dir2, v2, _rk2) = new_vault();
        v2.enable_pin(PW, &bio(2), PIN, BOOT, NOW).unwrap();
        drop(v2);
        assert_eq!(
            Vault::unlock_pin(dir2.path(), &bio(2), "111111", BOOT + 1, NOW).err(),
            Some(Error::PinInvalid)
        );
        assert!(Vault::pin_slot_paused(dir2.path()));

        let later = exp - 10;
        assert!(matches!(
            Vault::unlock(dir.path(), PW, BOOT, later),
            Ok(UnlockResult::Open(_))
        ));
        assert!(Vault::unlock_pin(dir.path(), &bio(2), PIN, BOOT, exp + 1).is_ok());
    }

    #[test]
    fn wrong_pin_also_pauses_face_id_until_the_master_password() {
        let (dir, v, _rk) = new_vault();
        v.enable_biometric(PW, &bio(1), BOOT, NOW).unwrap();
        v.enable_pin(PW, &bio(2), PIN, BOOT, NOW).unwrap();
        drop(v);
        assert_eq!(
            Vault::unlock_pin(dir.path(), &bio(2), "000000", BOOT, NOW).err(),
            Some(Error::PinInvalid)
        );
        assert!(!Vault::biometric_slot_exists(dir.path()));
        assert_eq!(
            Vault::unlock_biometric(dir.path(), &bio(1), BOOT, NOW).err(),
            Some(Error::BiometricInvalid)
        );
        let UnlockResult::Open(v) = Vault::unlock(dir.path(), PW, BOOT, NOW).unwrap() else {
            panic!("expected Open");
        };
        assert!(v.is_biometric_enabled());
        drop(v);
        assert!(Vault::unlock_biometric(dir.path(), &bio(1), BOOT, NOW).is_ok());

        // A PIN rejected by the Secure Enclave pauses both the same way.
        Vault::pause_after_wrong_pin(dir.path()).unwrap();
        assert!(Vault::biometric_slot_paused(dir.path()) && Vault::pin_slot_paused(dir.path()));
        let UnlockResult::Open(v) = Vault::unlock(dir.path(), PW, BOOT, NOW).unwrap() else {
            panic!("expected Open");
        };
        drop(v);
        assert!(!Vault::biometric_slot_paused(dir.path()));

        // A right PIN keeps Face ID.
        assert!(Vault::unlock_pin(dir.path(), &bio(2), PIN, BOOT, NOW).is_ok());
        assert!(Vault::biometric_slot_exists(dir.path()));

        // Turning Face ID off while it is paused leaves nothing behind to resume.
        assert!(Vault::unlock_pin(dir.path(), &bio(2), "111111", BOOT, NOW).is_err());
        Vault::remove_biometric_slot(dir.path()).unwrap();
        let UnlockResult::Open(v) = Vault::unlock(dir.path(), PW, BOOT, NOW).unwrap() else {
            panic!("expected Open");
        };
        assert!(!v.is_biometric_enabled());
    }

    #[test]
    fn pin_and_biometric_are_independent() {
        let (dir, v, _rk) = new_vault();
        v.enable_biometric(PW, &bio(1), BOOT, NOW).unwrap();
        v.enable_pin(PW, &bio(2), PIN, BOOT, NOW).unwrap();
        v.disable_pin().unwrap();
        assert!(v.is_biometric_enabled());
        assert!(!v.is_pin_enabled());
        drop(v);
        assert!(Vault::unlock_biometric(dir.path(), &bio(1), BOOT, NOW).is_ok());
    }

    #[test]
    fn biometric_slot_bytes_do_not_open_as_pin_slot() {
        let (dir, v, _rk) = new_vault();
        v.enable_biometric(PW, &bio(1), BOOT, NOW).unwrap();
        drop(v);
        fs::copy(slot_file(dir.path()), pin_file(dir.path())).unwrap();
        assert_eq!(
            Vault::unlock_pin(dir.path(), &bio(1), PIN, BOOT, NOW).err(),
            Some(Error::PinInvalid)
        );
    }

    #[test]
    fn duress_unlock_removes_pin_slot() {
        let (dir, v, _rk) = new_vault();
        v.set_duress(PW, "duress pw").unwrap();
        v.enable_pin(PW, &bio(2), PIN, BOOT, NOW).unwrap();
        drop(v);
        let UnlockResult::Duress(_) = Vault::unlock(dir.path(), "duress pw", BOOT, NOW).unwrap()
        else {
            panic!("expected Duress");
        };
        assert!(!Vault::pin_slot_exists(dir.path()));
    }

    #[test]
    fn biometric_needs_matching_header() {
        let (dir, v, _rk) = new_vault();
        v.enable_biometric(PW, &bio(1), BOOT, NOW).unwrap();
        drop(v);
        let other = tempfile::tempdir().unwrap();
        Vault::create(other.path(), PW, KdfParams::DEFAULT).unwrap();
        fs::create_dir_all(other.path().join("local")).unwrap();
        fs::copy(slot_file(dir.path()), slot_file(other.path())).unwrap();
        assert_eq!(
            Vault::unlock_biometric(other.path(), &bio(1), BOOT, NOW).err(),
            Some(Error::BiometricInvalid)
        );
    }

    #[test]
    fn biometric_enable_needs_writable_vault() {
        let (_dir, v, _rk) = new_vault();
        v.lock();
        assert_eq!(
            v.enable_biometric(PW, &bio(1), BOOT, NOW),
            Err(Error::Locked)
        );
    }

    #[test]
    fn duress_state_is_tracked_and_persisted() {
        let (dir, v, _rk) = new_vault();
        assert!(!v.is_duress_enabled());
        v.set_duress(PW, "duress pw").unwrap();
        assert!(v.is_duress_enabled());
        drop(v);
        let v = open(dir.path(), PW);
        assert!(v.is_duress_enabled());
        // An import (state rewrite) keeps the flag.
        import(&v, b"a", b"t");
        drop(v);
        let v = open(dir.path(), PW);
        assert!(v.is_duress_enabled());
        v.disable_duress(PW).unwrap();
        assert!(!v.is_duress_enabled());
        drop(v);
        let v = open(dir.path(), PW);
        assert!(!v.is_duress_enabled());
        v.set_duress(PW, "duress pw").unwrap();
        // Header v2 keeps salt and duress across a password change (crypto §6.7).
        v.change_password(PW, "new pw", KdfParams::DEFAULT).unwrap();
        assert!(v.is_duress_enabled());
        drop(v);
        assert!(open(dir.path(), "new pw").is_duress_enabled());
        let v = open(dir.path(), "new pw");
        v.lock();
        assert!(!v.is_duress_enabled());
    }

    #[test]
    fn rotate_recovery_requires_master_password() {
        let (dir, v, old_rk) = new_vault();
        v.set_duress(PW, "duress pw").unwrap();
        assert_eq!(v.rotate_recovery("nope").err(), Some(Error::WrongPassword));
        assert_eq!(
            v.rotate_recovery("duress pw").err(),
            Some(Error::WrongPassword)
        );
        assert_eq!(v.rotate_recovery("").err(), Some(Error::EmptyPassword));
        drop(v);
        assert!(Vault::unlock_recovery(dir.path(), &old_rk, BOOT, NOW).is_ok());
    }

    #[test]
    fn reset_password_sets_password_and_key_and_keeps_data() {
        let (dir, v, old_rk) = new_vault();
        let id = import(&v, b"data", b"t");
        v.set_duress(PW, "duress pw").unwrap();
        v.enable_biometric(PW, &bio(1), BOOT, NOW).unwrap();
        v.enable_pin(PW, &bio(2), "482916", BOOT, NOW).unwrap();
        drop(v);

        let (v, rk) = Vault::reset_password(dir.path(), &old_rk, "new pw").unwrap();
        assert_eq!(v.items().unwrap()[0].id, id);
        assert!(!v.is_read_only());
        assert!(v.is_duress_enabled());
        drop(v);
        assert!(!Vault::biometric_slot_exists(dir.path()));
        assert!(!Vault::pin_slot_exists(dir.path()));

        assert!(matches!(
            Vault::unlock(dir.path(), PW, BOOT, NOW).unwrap(),
            UnlockResult::WrongPassword
        ));
        let err = Vault::check_recovery(dir.path(), &old_rk).err();
        assert_eq!(err, Some(Error::WrongRecoveryKey));
        assert_eq!(Vault::check_recovery(dir.path(), &rk), Ok(MAIN_SLOT));
        let v = open(dir.path(), "new pw");
        let o = v.items().unwrap()[0].objects[&ObjectRole::Original];
        assert_eq!(v.open_object(o).unwrap().read_all().unwrap(), b"data");
        drop(v);
        // The duress password was neither changed nor lost.
        assert!(matches!(
            Vault::unlock(dir.path(), "duress pw", BOOT, NOW).unwrap(),
            UnlockResult::Duress(_)
        ));
    }

    #[test]
    fn failed_or_abandoned_reset_changes_nothing() {
        let (dir, v, rk) = new_vault();
        v.set_duress(PW, "duress pw").unwrap();
        let (_, inner_rk) = v.create_inner(PW, INNER_PW).unwrap();
        v.enable_biometric(PW, &bio(1), BOOT, NOW).unwrap();
        drop(v);
        let path = dir.path().join("vault.zev");
        let slot = fs::read(slot_file(dir.path())).unwrap();
        let header = fs::read(&path).unwrap();

        // Entering the key alone is only a check.
        assert_eq!(Vault::check_recovery(dir.path(), &rk), Ok(MAIN_SLOT));
        assert!(Vault::check_recovery(dir.path(), "garbage").is_err());
        let (_other, _v, other_rk) = new_vault();
        for (key, new, want) in [
            (other_rk.as_str(), "new pw", Error::WrongRecoveryKey),
            ("garbage", "new pw", Error::RecoveryKeyFormat),
            (rk.as_str(), "", Error::EmptyPassword),
            // Passwords of other vaults and the duress password look alike.
            (rk.as_str(), INNER_PW, Error::PasswordInUse),
            (rk.as_str(), "duress pw", Error::PasswordInUse),
            (inner_rk.as_str(), PW, Error::PasswordInUse),
        ] {
            let got = Vault::reset_password(dir.path(), key, new).err();
            assert_eq!(got, Some(want));
        }
        assert_eq!(fs::read(&path).unwrap(), header);
        assert_eq!(fs::read(slot_file(dir.path())).unwrap(), slot);
        drop(open(dir.path(), PW));
        assert!(Vault::unlock_recovery(dir.path(), &rk, BOOT, NOW).is_ok());
    }

    #[test]
    fn reset_reaches_only_the_vault_of_the_key() {
        let (dir, v, rk) = new_vault();
        let main_item = import(&v, b"main", b"t");
        let (slot, inner_rk) = v.create_inner(PW, INNER_PW).unwrap();
        v.enable_biometric(PW, &bio(1), BOOT, NOW).unwrap();
        drop(v);
        let inner = open(dir.path(), INNER_PW);
        let inner_item = import(&inner, b"inner", b"t");
        drop(inner);

        // Main vault: the Inner Enclave keeps password, key and contents.
        let (v, new_rk) = Vault::reset_password(dir.path(), &rk, "new main").unwrap();
        assert!(v.is_main_vault());
        assert_eq!(v.items().unwrap().len(), 1);
        v.enable_biometric("new main", &bio(1), BOOT, NOW).unwrap();
        drop(v);
        let inner = open(dir.path(), INNER_PW);
        assert_eq!(inner.slot(), Some(slot));
        assert_eq!(inner.items().unwrap()[0].id, inner_item);
        drop(inner);

        // Its own key resets the Inner Enclave and leaves the main vault alone, Face ID included.
        assert_eq!(Vault::check_recovery(dir.path(), &inner_rk), Ok(slot));
        let (inner, new_inner_rk) =
            Vault::reset_password(dir.path(), &inner_rk, "new inner").unwrap();
        assert_eq!(inner.slot(), Some(slot));
        assert_eq!(inner.items().unwrap()[0].id, inner_item);
        drop(inner);
        assert!(Vault::biometric_slot_exists(dir.path()));
        let v = open(dir.path(), "new main");
        assert_eq!(v.items().unwrap()[0].id, main_item);
        drop(v);
        assert_eq!(Vault::check_recovery(dir.path(), &new_rk), Ok(MAIN_SLOT));
        assert_eq!(Vault::check_recovery(dir.path(), &new_inner_rk), Ok(slot));
        assert!(Vault::check_recovery(dir.path(), &inner_rk).is_err());
    }

    #[test]
    fn reset_works_on_a_read_only_vault() {
        let (dir, v, rk) = new_vault();
        let id = import(&v, b"data", b"t");
        drop(v);
        // No local state next to a journal counts as a possible rollback.
        fs::remove_dir_all(dir.path().join("local")).unwrap();
        let (v, _) = Vault::reset_password(dir.path(), &rk, "new pw").unwrap();
        assert!(v.is_read_only());
        assert_eq!(v.items().unwrap()[0].id, id);
        v.accept_current_state("new pw").unwrap();
        assert!(!v.is_read_only());
        drop(v);
        assert!(!open(dir.path(), "new pw").is_read_only());
    }

    fn read_note(v: &Vault, id: ItemId) -> String {
        let items = v.items().unwrap();
        let it = items.iter().find(|it| it.id == id).expect("live note");
        let o = it.objects[&ObjectRole::Original];
        String::from_utf8(v.open_object(o).unwrap().read_all().unwrap()).unwrap()
    }

    #[test]
    fn note_versions_replace_each_other_in_their_folder() {
        let (dir, v, _) = new_vault();
        let folder = v.create_folder("Ideas", None).unwrap();
        let text = "\n  Shopping \u{1f34e}\nMilk\n";
        let a = v.save_note(None, &[folder], text, 1000).unwrap().unwrap();
        assert_eq!(read_note(&v, a), text);
        let it = v.items().unwrap().remove(0);
        assert_eq!(it.kind, ItemKind::Document);
        assert_eq!(it.meta.filename.as_deref(), Some("Shopping \u{1f34e}.txt"));
        assert_eq!(it.meta.mime.as_deref(), Some(NOTE_MIME));
        assert_eq!((it.meta.imported, it.meta.created), (1000, None));
        assert_eq!(it.meta.size, Some(text.len() as u64));
        assert_eq!(it.albums, vec![folder]);

        let b = v.save_note(Some(a), &[], "Errands", 2000).unwrap().unwrap();
        assert_ne!(a, b);
        assert_eq!(read_note(&v, b), "Errands");
        let items = v.items().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].albums, vec![folder]);
        assert_eq!(items[0].meta.imported, 2000);
        // The text of the old version is gone from the disk.
        assert_eq!(blobs_under(dir.path()), 1);
        drop(v);
        assert_eq!(read_note(&open(dir.path(), PW), b), "Errands");
    }

    #[test]
    fn note_saved_after_its_version_is_gone_becomes_a_second_note() {
        let (_dir, v, _) = new_vault();
        let folder = v.create_folder("Ideas", None).unwrap();
        let photos = v.create_album("Trip").unwrap();
        let a = v.save_note(None, &[folder], "one", 1).unwrap().unwrap();
        let b = v.save_note(Some(a), &[folder], "two", 2).unwrap().unwrap();
        // `a` is the version another editor still shows. Albums never take a note.
        let c = v
            .save_note(Some(a), &[folder, photos, AlbumId([9; 16])], "three", 3)
            .unwrap()
            .unwrap();
        assert_eq!(read_note(&v, b), "two");
        assert_eq!(read_note(&v, c), "three");
        assert!(v.items().unwrap().iter().all(|i| i.albums == vec![folder]));
    }

    #[test]
    fn blank_note_is_discarded_and_an_emptied_one_goes_to_the_trash() {
        let (dir, v, _) = new_vault();
        assert_eq!(v.save_note(None, &[], " \n\t\n", 1), Ok(None));
        assert_eq!(v.items().unwrap().len(), 0);
        assert_eq!(blobs_under(dir.path()), 0);

        let a = v.save_note(None, &[], "keep me", 1).unwrap().unwrap();
        assert_eq!(v.save_note(Some(a), &[], "", 5), Ok(None));
        assert_eq!(v.save_note(Some(a), &[], "\n", 6), Ok(None));
        let it = v.items().unwrap().remove(0);
        assert_eq!((it.id, it.meta.trashed), (a, Some(5)));
        assert_eq!(read_note(&v, a), "keep me");
        // Typing on replaces it and takes it out of the trash.
        let b = v.save_note(Some(a), &[], "more", 7).unwrap().unwrap();
        let it = v.items().unwrap().remove(0);
        assert_eq!((it.id, it.meta.trashed), (b, None));
    }

    #[test]
    fn save_note_never_replaces_another_item_and_needs_an_open_vault() {
        let (dir, v, _) = new_vault();
        let photo = import(&v, b"photo", b"t");
        assert_eq!(
            v.save_note(Some(photo), &[], "x", 1),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            v.save_note(Some(photo), &[], "", 1),
            Err(Error::InvalidInput)
        );
        assert_eq!(v.items().unwrap().len(), 1);
        v.lock();
        assert_eq!(v.save_note(None, &[], "x", 1), Err(Error::Locked));
        drop(v);
        // Possible rollback: read-only, nothing is written.
        fs::remove_dir_all(dir.path().join("local")).unwrap();
        let v = open(dir.path(), PW);
        let before = blobs_under(dir.path());
        assert_eq!(v.save_note(None, &[], "x", 1), Err(Error::ReadOnly));
        assert_eq!(blobs_under(dir.path()), before);
    }

    #[test]
    fn notes_travel_in_a_backup_and_live_in_an_inner_enclave() {
        let (dir, v, _) = new_vault();
        v.create_inner(PW, INNER_PW).unwrap();
        drop(v);
        let inner = open(dir.path(), INNER_PW);
        let a = inner.save_note(None, &[], "secret", 1).unwrap().unwrap();
        let b = inner
            .save_note(Some(a), &[], "secret 2", 2)
            .unwrap()
            .unwrap();
        let out = dir.path().join("inner.zenx");
        inner.export_to(&out, |_, _| {}).unwrap();
        drop(inner);
        // The main vault neither sees nor sweeps it.
        let main = sweep_now(dir.path(), PW);
        assert!(main.items().unwrap().is_empty());
        drop(main);
        assert_eq!(read_note(&open(dir.path(), INNER_PW), b), "secret 2");

        let other = tempfile::tempdir().unwrap();
        let root = other.path().join("v");
        Vault::import_from(&root, &out, ImportSecret::Password(INNER_PW.into())).unwrap();
        assert_eq!(read_note(&open(&root, INNER_PW), b), "secret 2");
    }

    #[test]
    fn verify_password_checks_master_only() {
        let (_dir, v, _rk) = new_vault();
        v.set_duress(PW, "duress pw").unwrap();
        assert_eq!(v.verify_password(PW), Ok(()));
        assert_eq!(v.verify_password("nope"), Err(Error::WrongPassword));
        assert_eq!(v.verify_password("duress pw"), Err(Error::WrongPassword));
        assert_eq!(v.verify_password(""), Err(Error::EmptyPassword));
    }

    #[test]
    fn erase_requires_master_password() {
        let (dir, v, _rk) = new_vault();
        import(&v, b"data", b"t");
        v.set_duress(PW, "duress pw").unwrap();
        v.enable_biometric(PW, &bio(1), BOOT, NOW).unwrap();
        let before = files_under(dir.path());
        assert_eq!(v.erase("nope"), Err(Error::WrongPassword));
        assert_eq!(v.erase("duress pw"), Err(Error::WrongPassword));
        assert_eq!(v.erase(""), Err(Error::EmptyPassword));
        assert_eq!(files_under(dir.path()), before);
        assert!(v.items().is_ok());

        v.erase(PW).unwrap();
        assert_eq!(files_under(dir.path()), 0);
        assert_eq!(v.items().err(), Some(Error::Locked));
        assert_eq!(v.erase(PW), Err(Error::Locked));
        assert_eq!(
            Vault::unlock(dir.path(), PW, BOOT, NOW).err(),
            Some(Error::NotAVault)
        );
    }

    #[test]
    fn intruder_photos_are_sealed_while_locked_and_kept_as_items() {
        let (dir, v, _rk) = new_vault();
        // Off: nothing is captured.
        assert!(!Vault::capture_intruder(dir.path(), 1, Attempt::Pin, b"jpeg").unwrap());
        v.enable_intruder().unwrap();
        assert!(v.is_intruder_enabled() && Vault::intruder_enabled_at(dir.path()));
        v.lock();

        assert!(Vault::capture_intruder(dir.path(), 1_000, Attempt::Password, b"first").unwrap());
        assert!(Vault::capture_intruder(dir.path(), 2_000, Attempt::Biometric, b"second").unwrap());
        // Locked files are opaque: the JPEG bytes do not appear on disk.
        let raw: Vec<u8> = fs::read_dir(dir.path().join("local/intruder"))
            .unwrap()
            .flat_map(|e| fs::read(e.unwrap().path()).unwrap())
            .collect();
        assert!(!raw.windows(5).any(|w| w == b"first"));

        let v = open(dir.path(), PW);
        let (photos, rejected) = v.pending_intruders().unwrap();
        assert_eq!(rejected, 0);
        assert_eq!(
            photos
                .iter()
                .map(|p| (p.at_ms, p.attempt, p.jpeg.to_vec()))
                .collect::<Vec<_>>(),
            vec![
                (1_000, Attempt::Password, b"first".to_vec()),
                (2_000, Attempt::Biometric, b"second".to_vec())
            ]
        );

        // Keeping one: an intruder item that never joins an album.
        let mut m = meta();
        m.created = Some(1_000);
        m.attempt = Some("password".into());
        let mut s = v.begin_import(ItemKind::Intruder, m).unwrap();
        put(ObjectRole::Original, &photos[0].jpeg, &mut s);
        let kept = s.commit().unwrap();
        v.discard_pending_intruders().unwrap();
        assert!(v.pending_intruders().unwrap().0.is_empty());
        let album = v.create_album("Trip").unwrap();
        assert_eq!(v.add_to_album(album, &[kept]), Err(Error::InvalidInput));

        drop(v);
        let v = open(dir.path(), PW);
        let item = v
            .items()
            .unwrap()
            .into_iter()
            .find(|it| it.id == kept)
            .unwrap();
        assert_eq!(item.kind, ItemKind::Intruder);
        assert_eq!(item.meta.attempt.as_deref(), Some("password"));

        v.disable_intruder().unwrap();
        assert!(!Vault::capture_intruder(dir.path(), 3_000, Attempt::Pin, b"x").unwrap());
    }

    #[test]
    fn documents_and_folders() {
        let (dir, v, _rk) = new_vault();
        let photo = import(&v, b"p", b"tp");
        let mut m = meta();
        m.mime = Some("application/pdf".into());
        m.pages = Some(2);
        let mut s = v.begin_import(ItemKind::Document, m).unwrap();
        put(ObjectRole::Original, b"%PDF-1.7", &mut s);
        put(ObjectRole::ThumbSmall, b"td", &mut s);
        let doc = s.commit().unwrap();
        let summary = |v: &Vault, id| {
            v.items()
                .unwrap()
                .into_iter()
                .find(|it| it.id == id)
                .unwrap()
        };
        assert_eq!(summary(&v, doc).kind, ItemKind::Document);
        assert_eq!(summary(&v, doc).meta.pages, Some(2));

        let folder = v.create_folder("Rechnungen", None).unwrap();
        let album = v.create_album("Trip").unwrap();
        // Documents only go into folders, photos only into albums; nothing is written.
        assert_eq!(v.add_to_album(folder, &[photo]), Err(Error::InvalidInput));
        assert_eq!(v.add_to_album(album, &[doc]), Err(Error::InvalidInput));
        assert_eq!(
            v.add_to_album(folder, &[doc, photo]),
            Err(Error::InvalidInput)
        );
        assert!(v.album_items(folder).unwrap().is_empty());
        v.add_to_album(folder, &[doc]).unwrap();
        v.add_to_album(album, &[photo]).unwrap();
        v.set_meta(doc, "filename", Value::text("Rechnung.pdf"))
            .unwrap();

        let check = |v: &Vault| {
            let albums = v.albums().unwrap();
            let kind = |id| albums.iter().find(|a| a.id == id).unwrap().kind;
            assert_eq!(kind(folder), AlbumKind::Documents);
            assert_eq!(kind(album), AlbumKind::Photos);
            assert_eq!(v.album_items(folder).unwrap(), vec![doc]);
            assert_eq!(v.album_items(album).unwrap(), vec![photo]);
            let d = summary(v, doc);
            assert_eq!(
                (d.kind, d.meta.filename.as_deref()),
                (ItemKind::Document, Some("Rechnung.pdf"))
            );
        };
        check(&v);
        // From the encrypted state cache, then rebuilt from the journal alone.
        drop(v);
        let v = open(dir.path(), PW);
        check(&v);
        drop(v);
        fs::remove_file(dir.path().join("local").join("state-0.zeo")).unwrap();
        let v = open(dir.path(), PW);
        check(&v);
    }

    #[test]
    fn subfolders_two_levels_and_cascading_delete() {
        let (_dir, v, _rk) = new_vault();
        let top = v.create_folder("Rechnungen", None).unwrap();
        let sub = v.create_folder("2026", Some(top)).unwrap();
        // No third level, no photo album as parent, no unknown parent.
        assert_eq!(v.create_folder("Q1", Some(sub)), Err(Error::InvalidInput));
        let album = v.create_album("Trip").unwrap();
        assert_eq!(v.create_folder("X", Some(album)), Err(Error::InvalidInput));
        assert_eq!(
            v.create_folder("X", Some(AlbumId([7; 16]))),
            Err(Error::NotFound)
        );
        let parent_of = |id| {
            v.albums()
                .unwrap()
                .into_iter()
                .find(|a| a.id == id)
                .unwrap()
                .parent
        };
        assert_eq!(parent_of(sub), Some(top));
        assert_eq!(parent_of(top), None);
        // Folder only: the subfolder moves up.
        v.delete_album(top, true).unwrap();
        assert_eq!(parent_of(sub), None);
        // Folder with contents: the subfolder goes too.
        let top = v.create_folder("Verträge", None).unwrap();
        v.create_folder("Wohnung", Some(top)).unwrap();
        v.delete_album(top, false).unwrap();
        let mut ids: Vec<_> = v.albums().unwrap().into_iter().map(|a| a.id).collect();
        ids.sort();
        let mut want = vec![album, sub];
        want.sort();
        assert_eq!(ids, want);
    }

    #[test]
    fn folders_go_to_the_trash_with_their_documents() {
        let (_dir, v, _rk) = new_vault();
        let doc = |v: &Vault| {
            let mut s = v.begin_import(ItemKind::Document, meta()).unwrap();
            put(ObjectRole::Original, b"%PDF", &mut s);
            s.commit().unwrap()
        };
        let (a, b, earlier) = (doc(&v), doc(&v), doc(&v));
        let top = v.create_folder("Verträge", None).unwrap();
        let sub = v.create_folder("Wohnung", Some(top)).unwrap();
        v.add_to_album(top, &[a, earlier]).unwrap();
        v.add_to_album(sub, &[b]).unwrap();
        // Already in the trash before the folder: keeps its own timestamp.
        v.trash_items(&[earlier], NOW_MS - 5).unwrap();

        v.trash_folder(top, NOW_MS).unwrap();
        assert_eq!(v.trash_folder(top, NOW_MS), Err(Error::InvalidInput));
        let trashed = |v: &Vault, id| {
            v.albums()
                .unwrap()
                .into_iter()
                .find(|f| f.id == id)
                .unwrap()
                .trashed_at
        };
        assert_eq!(
            (trashed(&v, top), trashed(&v, sub)),
            (Some(NOW_MS), Some(NOW_MS))
        );
        let item_trashed = |v: &Vault, id| {
            v.items()
                .unwrap()
                .into_iter()
                .find(|it| it.id == id)
                .unwrap()
                .meta
                .trashed
        };
        assert_eq!(item_trashed(&v, a), Some(NOW_MS));
        assert_eq!(item_trashed(&v, b), Some(NOW_MS));

        v.restore_folder(top).unwrap();
        assert_eq!((trashed(&v, top), trashed(&v, sub)), (None, None));
        assert_eq!((item_trashed(&v, a), item_trashed(&v, b)), (None, None));
        assert_eq!(item_trashed(&v, earlier), Some(NOW_MS - 5));
        assert_eq!(v.album_items(sub).unwrap(), vec![b]);

        // For good: the folder, its subfolder and the documents trashed with it.
        v.trash_folder(top, NOW_MS + 1).unwrap();
        v.delete_trashed_folder(top).unwrap();
        assert!(v.albums().unwrap().is_empty());
        let left: Vec<_> = v.items().unwrap().into_iter().map(|it| it.id).collect();
        assert_eq!(left, vec![earlier]);
    }

    #[test]
    fn trashed_folders_expire() {
        let (_dir, v, _rk) = new_vault();
        let f = v.create_folder("Alt", None).unwrap();
        v.trash_folder(f, NOW_MS).unwrap();
        v.purge_expired(NOW_MS + TRASH_RETENTION_MS - 1).unwrap();
        assert_eq!(v.albums().unwrap().len(), 1);
        v.purge_expired(NOW_MS + TRASH_RETENTION_MS).unwrap();
        assert!(v.albums().unwrap().is_empty());
    }

    #[test]
    fn albums_round_trip() {
        let (dir, v, _rk) = new_vault();
        let a = import(&v, b"a", b"ta");
        let b = import(&v, b"b", b"tb");
        let album = v.create_album("  Trip ").unwrap();
        assert_eq!(v.create_album(" "), Err(Error::InvalidInput));
        assert_eq!(v.create_album(&"x".repeat(101)), Err(Error::InvalidInput));
        let list = v.albums().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "Trip");
        assert_eq!((list[0].item_count, list[0].cover_item), (0, None));

        v.add_to_album(album, &[a, b]).unwrap();
        v.add_to_album(album, &[a]).unwrap();
        assert_eq!(v.album_items(album).unwrap().len(), 2);
        assert_eq!(v.albums().unwrap()[0].item_count, 2);
        assert!(v.items().unwrap().iter().all(|it| it.albums == vec![album]));
        // Unknown ids are rejected and nothing is written.
        assert_eq!(
            v.add_to_album(album, &[a, ItemId([7; 16])]),
            Err(Error::NotFound)
        );
        assert_eq!(v.add_to_album(AlbumId([7; 16]), &[a]), Err(Error::NotFound));

        v.remove_from_album(album, &[a]).unwrap();
        v.rename_album(album, "Berge").unwrap();
        assert_eq!(v.album_items(album).unwrap(), vec![b]);
        assert_eq!(v.albums().unwrap()[0].cover_item, Some(b));

        // Persists across unlock; deleting an item drops it from the album.
        drop(v);
        let v = open(dir.path(), PW);
        assert_eq!(v.albums().unwrap()[0].name, "Berge");
        v.delete_items(&[b]).unwrap();
        assert!(v.album_items(album).unwrap().is_empty());
        assert_eq!(v.items().unwrap().len(), 1);
        assert!(v.items().unwrap()[0].albums.is_empty());

        // Deleting the album keeps the photos.
        v.add_to_album(album, &[a]).unwrap();
        v.delete_album(album, false).unwrap();
        assert!(v.albums().unwrap().is_empty());
        assert_eq!(v.album_items(album), Err(Error::NotFound));
        assert_eq!(v.delete_album(album, false), Err(Error::NotFound));
        assert_eq!(v.items().unwrap().len(), 1);
        assert!(v.items().unwrap()[0].albums.is_empty());
        drop(v);
        let v = open(dir.path(), PW);
        assert!(v.albums().unwrap().is_empty());
    }

    #[test]
    fn album_pin_and_visibility() {
        let (dir, v, _rk) = new_vault();
        let a = import(&v, b"a", b"ta");
        let b = import(&v, b"b", b"tb");
        let c = import(&v, b"c", b"tc");
        let open_album = v.create_album("Open").unwrap();
        let locked = v.create_album("Locked").unwrap();
        v.add_to_album(open_album, &[a]).unwrap();
        v.add_to_album(locked, &[a, b]).unwrap();

        let summary = |v: &Vault, id| {
            v.albums()
                .unwrap()
                .into_iter()
                .find(|s| s.id == id)
                .unwrap()
        };
        let hidden = |v: &Vault, id| {
            v.items()
                .unwrap()
                .into_iter()
                .find(|i| i.id == id)
                .unwrap()
                .hidden_in_all
        };
        assert!(!summary(&v, locked).locked && summary(&v, locked).show_in_all);
        assert_eq!(v.verify_album_pin(locked, "1234"), Ok(false));
        assert!(!hidden(&v, a) && !hidden(&v, b) && !hidden(&v, c));

        for bad in ["", "123", "12345", "12a4", "١٢٣٤"] {
            assert_eq!(v.set_album_pin(locked, Some(bad)), Err(Error::InvalidInput));
        }
        let unknown = AlbumId([7; 16]);
        assert_eq!(v.set_album_pin(unknown, Some("1234")), Err(Error::NotFound));
        assert_eq!(v.verify_album_pin(unknown, "1234"), Err(Error::NotFound));
        v.set_album_pin(locked, Some("1234")).unwrap();
        assert_eq!(v.verify_album_pin(locked, "1234"), Ok(true));
        assert_eq!(v.verify_album_pin(locked, "1235"), Ok(false));
        assert_eq!(v.verify_album_pin(locked, "123"), Ok(false));
        assert_eq!(v.verify_album_pin(open_album, "1234"), Ok(false));

        // Locking defaults to hidden; an item in a shown and a hidden album is hidden.
        let s = summary(&v, locked);
        assert!(s.locked && !s.show_in_all);
        assert!(hidden(&v, a) && hidden(&v, b) && !hidden(&v, c));

        // Explicit show wins and persists across unlock.
        v.set_album_show_in_all(locked, true).unwrap();
        assert!(!hidden(&v, a) && !hidden(&v, b));
        v.set_album_show_in_all(locked, false).unwrap();
        drop(v);
        let v = open(dir.path(), PW);
        assert_eq!(v.verify_album_pin(locked, "1234"), Ok(true));
        assert!(!summary(&v, locked).show_in_all && hidden(&v, a));

        // Removing the code keeps the explicit choice; the album is open again.
        v.set_album_pin(locked, None).unwrap();
        assert!(!summary(&v, locked).locked && !summary(&v, locked).show_in_all);
        assert_eq!(v.verify_album_pin(locked, "1234"), Ok(false));
        assert!(hidden(&v, b));

        // Deleting the hidden album un-hides its items.
        v.delete_album(locked, false).unwrap();
        assert!(!hidden(&v, a) && !hidden(&v, b));
    }

    #[test]
    fn trash_restore_and_album_views() {
        let (dir, v, _rk) = new_vault();
        let a = import(&v, b"a", b"ta");
        let b = import(&v, b"b", b"tb");
        let album = v.create_album("Trip").unwrap();
        v.add_to_album(album, &[a, b]).unwrap();
        let trashed = |v: &Vault, id: ItemId| {
            v.items()
                .unwrap()
                .iter()
                .find(|it| it.id == id)
                .unwrap()
                .meta
                .trashed
        };

        v.trash_items(&[a], 1000).unwrap();
        assert_eq!(trashed(&v, a), Some(1000));
        assert_eq!(trashed(&v, b), None);
        // Already trashed items keep their date.
        v.trash_items(&[a, b], 2000).unwrap();
        assert_eq!((trashed(&v, a), trashed(&v, b)), (Some(1000), Some(2000)));
        // Trashed items are out of album views but keep their membership.
        assert_eq!(v.album_items(album).unwrap(), Vec::<ItemId>::new());
        let s = &v.albums().unwrap()[0];
        assert_eq!((s.item_count, s.cover_item), (0, None));
        assert!(v.items().unwrap().iter().all(|it| it.albums == vec![album]));
        assert_eq!(
            v.trash_items(&[a, ItemId([7; 16])], 1),
            Err(Error::NotFound)
        );

        v.restore_items(&[a]).unwrap();
        v.restore_items(&[a]).unwrap();
        assert_eq!(v.album_items(album).unwrap(), vec![a]);
        let s = &v.albums().unwrap()[0];
        assert_eq!((s.item_count, s.cover_item), (1, Some(a)));

        // Persists across unlock.
        drop(v);
        let v = open(dir.path(), PW);
        assert_eq!((trashed(&v, a), trashed(&v, b)), (None, Some(2000)));
        // Permanent delete of a trashed item.
        let blobs = files_under(dir.path());
        v.delete_items(&[b]).unwrap();
        assert!(files_under(dir.path()) < blobs);
        assert_eq!(v.restore_items(&[b]), Err(Error::NotFound));
    }

    #[test]
    fn purge_expired_boundary() {
        let (_dir, v, _rk) = new_vault();
        let a = import(&v, b"a", b"ta");
        let b = import(&v, b"b", b"tb");
        let c = import(&v, b"c", b"tc");
        let t0 = 1_000_000;
        v.trash_items(&[a], t0).unwrap();
        v.trash_items(&[b], t0 + 1).unwrap();
        let ids =
            |v: &Vault| -> Vec<ItemId> { v.items().unwrap().iter().map(|it| it.id).collect() };

        // One ms before the retention ends nothing is purged.
        assert_eq!(v.purge_expired(t0 + TRASH_RETENTION_MS - 1), Ok(0));
        assert_eq!(ids(&v).len(), 3);
        // Exactly at the boundary the first item goes, the later one stays.
        assert_eq!(v.purge_expired(t0 + TRASH_RETENTION_MS), Ok(1));
        assert!(!ids(&v).contains(&a) && ids(&v).contains(&b) && ids(&v).contains(&c));
        assert_eq!(v.purge_expired(t0 + TRASH_RETENTION_MS), Ok(0));
        assert_eq!(v.purge_expired(t0 + TRASH_RETENTION_MS + 1), Ok(1));
        assert_eq!(ids(&v), vec![c]);
    }
}

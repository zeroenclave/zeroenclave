//! The vault's files in slots of equal size (sync.md §12): objects are packed into 8 MiB packs,
//! and the index under the link key says where they are. The sync engine sees a `Remote`.
//!
//! Nothing can be damaged by an interruption or by another device:
//! - New packs count only once the header record names them. The record is written last, into the
//!   older of two copies, and only if nobody else has written it meanwhile.
//! - A slot is written or scrubbed only in the version it had *before* the record was read or
//!   written that gave it to this device. A device that was asleep and has lost its reservation
//!   can therefore never overwrite what has been put there since.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::client::{Client, HeaderExtra, Info, Report};
use super::format::{
    encode_ops, join_segment, open_pack, seal_pack, split_segment, DeviceTag, Extent, Id, Index,
    Lease, Object, Op, PackKind, PackRef, Record, Reservation, PACK_PLAIN, TAIL_MAX,
};
use super::keys::{entry_header, LinkKey};
use super::resume::{Pack, Resume};
use super::zelt::keys::device_fp;
use super::{ServerError, ServerResult, ENTRY_LEN, HEADER_LEN, SLOT};
use crate::link::merge::same_vault;
use crate::link::remote::{
    PutHeader, Remote, RemoteError, RemoteHeader, RemoteObject, RemoteResult,
};
use crate::rng::{self, OsRandom};
use crate::store::{hex_id, parse_id};
use zeroize::Zeroizing;

/// How long reserved slots stay with a device that says nothing more.
const RESERVED_MS: u64 = 15 * 60 * 1000;
const COMMIT_TRIES: usize = 8;
/// Starts over after losing reserved slots before the pass gives up.
const LOST_TRIES: usize = 3;
/// Packs written before what is complete gets committed, so little is repeated after a break.
const PACKS_PER_COMMIT: usize = 8;
const BATCH_MAX: usize = 16;
const SEGMENTS_MAX: usize = 16;
/// Half empty packs put together in one pass: limits what a pass reads and writes for it.
const COMPACT_MAX: usize = 8;
/// Not for every small change.
const COMPACT_MIN: usize = 4;
const LEASE_MS: u64 = 10 * 60 * 1000;
const LEASE_COMPACT: u64 = 1;
/// Growing without any progress for this long counts as unreachable.
const GROW_PATIENCE: Duration = Duration::from_secs(60);

type Version = [u8; 16];

/// Slot operations of the server; `Client` in the app, a fake in tests.
pub trait Slots: Send + Sync {
    /// Server time of the latest answer, ms.
    fn now(&self) -> u64;
    fn info(&self) -> ServerResult<Info>;
    fn entry(&self) -> ServerResult<Option<Vec<u8>>>;
    fn stat(&self, from: u64, n: u64) -> ServerResult<Vec<Version>>;
    fn read(&self, slot: u64) -> ServerResult<(Vec<u8>, Version)>;
    fn write(
        &self,
        slot: u64,
        expected: &Version,
        data: Vec<u8>,
        extra: HeaderExtra,
    ) -> ServerResult<Version>;
    fn scrub(&self, slot: u64, expected: &Version) -> ServerResult<Version>;
    fn grow(&self, slots: u64) -> ServerResult<u64>;
    fn report(&self, report: &Report) -> ServerResult<()>;
    fn close(&self);
    fn purge(&self, order: &[u8]) -> ServerResult<()>;
    fn purge_order(&self) -> ServerResult<Option<Vec<u8>>>;
}

impl Slots for Client {
    fn now(&self) -> u64 {
        Client::now(self)
    }
    fn info(&self) -> ServerResult<Info> {
        Client::info(self)
    }
    fn entry(&self) -> ServerResult<Option<Vec<u8>>> {
        Client::entry(self)
    }
    fn stat(&self, from: u64, n: u64) -> ServerResult<Vec<Version>> {
        Client::stat(self, from, n)
    }
    fn read(&self, slot: u64) -> ServerResult<(Vec<u8>, Version)> {
        Client::read(self, slot)
    }
    fn write(
        &self,
        slot: u64,
        expected: &Version,
        data: Vec<u8>,
        extra: HeaderExtra,
    ) -> ServerResult<Version> {
        self.write_with(slot, expected, data, extra)
    }
    fn scrub(&self, slot: u64, expected: &Version) -> ServerResult<Version> {
        Client::scrub(self, slot, expected)
    }
    fn grow(&self, slots: u64) -> ServerResult<u64> {
        Client::grow(self, slots)
    }
    fn report(&self, report: &Report) -> ServerResult<()> {
        Client::report(self, report)
    }
    fn close(&self) {
        Client::close(self);
    }
    fn purge(&self, order: &[u8]) -> ServerResult<()> {
        Client::purge(self, order)
    }
    fn purge_order(&self) -> ServerResult<Option<Vec<u8>>> {
        Client::purge_order(self)
    }
}

/// This device, as other devices and the admin page see it.
#[derive(Debug, Clone)]
pub struct DeviceInfo {
    pub public_key: [u8; 32],
    pub model: String,
    pub name: Option<String>,
    pub app: String,
}

/// Why an operation stopped.
#[derive(Debug)]
enum Halt {
    Server(ServerError),
    /// Index or record does not hold together, or a pack is not what the index says.
    Damaged,
    /// Other devices kept writing.
    Busy,
    /// Reserved slots have gone to another device; start over with new ones.
    Lost,
    /// A segment needs this many reserved slots.
    NeedSlots(usize),
    /// The header is not the expected one.
    HeaderChanged,
    NotFound,
    /// This device has no space left.
    DeviceFull,
    Local,
}

impl From<ServerError> for Halt {
    fn from(e: ServerError) -> Self {
        Halt::Server(e)
    }
}

impl From<crate::Error> for Halt {
    fn from(_: crate::Error) -> Self {
        Halt::Local
    }
}

impl From<std::io::Error> for Halt {
    fn from(e: std::io::Error) -> Self {
        match e.kind() {
            std::io::ErrorKind::StorageFull => Halt::DeviceFull,
            _ => Halt::Local,
        }
    }
}

impl From<Halt> for RemoteError {
    fn from(h: Halt) -> Self {
        match h {
            Halt::Server(ServerError::NoSpace) => Self::QuotaExceeded,
            Halt::Server(ServerError::Unavailable | ServerError::Busy) => Self::Unavailable,
            Halt::Server(ServerError::Locked) => Self::KeyChanged,
            Halt::Server(ServerError::Refused) => Self::Refused,
            Halt::Damaged => Self::Damaged,
            Halt::Busy | Halt::Lost | Halt::HeaderChanged => Self::Busy,
            Halt::NotFound => Self::NotFound,
            Halt::DeviceFull => Self::DeviceFull,
            Halt::Server(_) | Halt::NeedSlots(_) | Halt::Local => Self::Failed,
        }
    }
}

type Step<T> = Result<T, Halt>;

/// An object on its way up.
struct Put {
    id: Id,
    src: PathBuf,
    size: u64,
    extents: Vec<Extent>,
}

/// Work since the last commit. Forgotten after any error: the next pass finds out from the index
/// what has arrived.
#[derive(Default)]
struct Pending {
    /// Reserved and not yet written, with the version that may be replaced.
    slots: BTreeMap<u64, Version>,
    open: Vec<u8>,
    open_slot: Option<(u64, Version)>,
    /// Written packs that the index does not name yet, with the version of their slot.
    written: BTreeMap<u64, (Id, Version)>,
    /// Packs of this device's earlier commits that pending objects reach into.
    committed: BTreeMap<u64, Id>,
    puts: Vec<Put>,
    /// The object that is being taken apart.
    current: Option<Put>,
    dels: BTreeSet<Id>,
    reserved: usize,
}

struct Copy {
    record: Record,
    plain: Vec<u8>,
}

#[derive(Default)]
struct State {
    versions: [Option<Version>; 2],
    copies: [Option<Copy>; 2],
    /// Slot of the current record.
    current: Option<usize>,
    index: Index,
    /// Segments are immutable, so their ops are read once.
    segments: BTreeMap<Vec<PackRef>, Vec<Op>>,
    pending: Pending,
    /// What an interrupted upload had reached.
    resume: Resume,
    /// Work was forgotten that the caller believes to be under way.
    broken: bool,
    /// Link key sealed for the entry block (crypto §6.9.2), as the server has it.
    sealed: Option<Vec<u8>>,
    /// An entry block made on this device, for its own vault.
    own_entry: Option<Vec<u8>>,
    /// The entry block does not match the record.
    entry_stale: bool,
    wanted: BTreeSet<Id>,
    by_slot: BTreeMap<u64, BTreeSet<Id>>,
    /// Objects partly on this device: slots still to be read.
    parts: BTreeMap<Id, BTreeSet<u64>>,
}

impl State {
    fn record(&self) -> Option<&Record> {
        Some(&self.copies[self.current?].as_ref()?.record)
    }

    fn used_slots(&self) -> BTreeSet<u64> {
        let mut used: BTreeSet<u64> = [0, 1].into();
        used.extend(self.index.packs.keys());
        if let Some(r) = self.record() {
            used.extend(r.segment_slots());
            used.extend(r.res.iter().flat_map(|r| &r.slots));
        }
        used
    }
}

pub struct PackStore {
    slots: Arc<dyn Slots>,
    key: LinkKey,
    server_pk: [u8; 32],
    tag: DeviceTag,
    device: DeviceInfo,
    /// Where objects are put together from their pieces.
    dir: PathBuf,
    /// Remembers unfinished uploads while the app is not running.
    uploads: Option<PathBuf>,
    /// Whether a pass may also put half empty packs together.
    compacts: AtomicBool,
    m: Mutex<State>,
}

/// Container sizes the server accepts: stages of √2, or the size reserved by the admin.
fn size_for(needed: u64, now: u64, reserved: u64) -> u64 {
    let stages = (0..64).map(|k| if k % 2 == 0 { 128 } else { 181 } << (k / 2));
    stages
        .chain((reserved > 0).then_some(reserved))
        .filter(|s| *s >= needed && *s > now)
        .min()
        .unwrap_or(u64::MAX)
}

impl PackStore {
    /// `dir` belongs to this store alone; what is in it is deleted.
    pub fn new(
        slots: Arc<dyn Slots>,
        key: LinkKey,
        server_pk: [u8; 32],
        device: DeviceInfo,
        dir: impl Into<PathBuf>,
    ) -> Self {
        let dir = dir.into();
        let _ = std::fs::remove_dir_all(&dir);
        let mut tag = DeviceTag::default();
        tag.copy_from_slice(&device_fp(&device.public_key)[..8]);
        Self {
            slots,
            key,
            server_pk,
            tag,
            device,
            dir,
            uploads: None,
            compacts: AtomicBool::new(true),
            m: Mutex::default(),
        }
    }

    /// Off while traffic costs money.
    pub fn set_compacts(&self, on: bool) {
        self.compacts.store(on, Ordering::Relaxed);
    }

    /// Goes on with uploads that were interrupted, also after the app was ended; `file` remembers
    /// them.
    pub fn resuming(mut self, file: impl Into<PathBuf>) -> Self {
        let file = file.into();
        let resume = Resume::load(&file, &self.key.upload_key(), &self.tag);
        self.lock().resume = resume;
        self.uploads = Some(file);
        self
    }

    /// Everything that is written and not yet named by the index, beside what is set aside.
    fn reached(&self, st: &State) -> Resume {
        let p = &st.pending;
        let written = p.written.iter().map(|(slot, (id, version))| {
            let version = Some(*version);
            (*slot, Pack { id: *id, version })
        });
        let committed = p.committed.iter().map(|(slot, id)| {
            let version = None;
            (*slot, Pack { id: *id, version })
        });
        let packs = written.chain(committed).collect();
        let puts = p.puts.iter().chain(&p.current);
        let mut all = st.resume.clone();
        all.add(puts.map(|p| (p.id, &p.extents[..])), &packs);
        all.tidy();
        all
    }

    fn remember(&self, resume: &Resume) {
        if let Some(file) = &self.uploads {
            resume.save(file, &self.key.upload_key(), &self.tag);
        }
    }

    /// Drops the work since the last commit, but not what has arrived of it.
    fn set_aside(&self, st: &mut State) {
        let reached = self.reached(st);
        if reached != st.resume {
            self.remember(&reached);
            st.resume = reached;
        }
        st.pending = Pending::default();
    }

    /// Pieces of an object that an interrupted upload has brought to the server and that are
    /// still there. Their packs move to the pending work.
    fn arrived(&self, st: &mut State, id: &Id, size: u64) -> Step<Vec<Extent>> {
        let Some(mut extents) = st.resume.take(id) else {
            return Ok(Vec::new());
        };
        let own: BTreeSet<u64> = st
            .record()
            .and_then(|r| r.res.iter().find(|r| r.dev == self.tag))
            .map(|r| r.slots.clone())
            .unwrap_or_default();
        // Read after the record that gives us the slots: nobody else can write them now.
        let ours: Vec<u64> = extents.iter().map(|e| e.slot).collect();
        let ours: BTreeSet<u64> = ours.into_iter().filter(|s| own.contains(s)).collect();
        let versions = self.versions(&ours.into_iter().collect::<Vec<_>>())?;
        let packs = &st.resume.packs;
        // `Some(None)`: the index names the pack by now, through another object
        let there = |e: &Extent| {
            let pack = packs.get(&e.slot)?;
            if st.index.packs.get(&e.slot).map(|(i, _)| i) == Some(&pack.id) {
                return Some((pack.id, None));
            }
            let same = pack.version.is_some() && versions.get(&e.slot) == pack.version.as_ref();
            same.then_some((pack.id, pack.version))
        };
        let found: Vec<_> = extents.iter().map_while(there).collect();
        extents.truncate(found.len());
        if extents.iter().map(|e| e.len).sum::<u64>() > size {
            extents.clear();
        }
        for (e, (id, version)) in extents.iter().zip(found) {
            match version {
                Some(v) => drop(st.pending.written.insert(e.slot, (id, v))),
                None => drop(st.pending.committed.insert(e.slot, id)),
            }
            st.pending.slots.remove(&e.slot);
        }
        st.resume.tidy();
        Ok(extents)
    }

    /// An entry block from `Vault::link_entry`, with the main vault open: needed when this device
    /// puts its vault on the server. Everybody else takes the sealed link key from the server.
    pub fn set_entry(&self, entry: &[u8]) {
        if entry.len() == ENTRY_LEN {
            self.lock().own_entry = Some(entry.to_vec());
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.m.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs one operation. After an error on the way nothing of the unfinished work is used
    /// again, and the next `flush` says so. One object that cannot be read, or that finds no
    /// space, does not take the others with it.
    fn run<T>(&self, f: impl FnOnce(&mut State) -> Step<T>) -> RemoteResult<T> {
        let mut st = self.lock();
        f(&mut st).map_err(|e| {
            let alone = matches!(
                e,
                Halt::NotFound
                    | Halt::HeaderChanged
                    | Halt::Local
                    | Halt::Server(ServerError::NoSpace)
            );
            if !alone {
                st.broken = !st.pending.puts.is_empty()
                    || st.pending.current.is_some()
                    || !st.pending.dels.is_empty();
                self.set_aside(&mut st);
            }
            e.into()
        })
    }

    // MARK: Record and index

    /// Takes over the current record if it has changed.
    fn refresh(&self, st: &mut State) -> Step<()> {
        let versions = self.slots.stat(0, 2)?;
        let before = st.current.map(|c| (c, st.versions[c]));
        for (slot, version) in versions.into_iter().enumerate().take(2) {
            if st.versions[slot] != Some(version) {
                let (region, version) = self.slots.read(slot as u64)?;
                let opened = Record::open(&region, slot as u64, &self.key);
                st.copies[slot] = opened.map(|(record, plain)| Copy { record, plain });
                st.versions[slot] = Some(version);
            }
        }
        let seq = |c: &Option<Copy>| c.as_ref().map(|c| c.record.seq);
        st.current = (0..2)
            .filter(|s| st.copies[*s].is_some())
            .max_by_key(|s| seq(&st.copies[*s]));
        match st.current {
            None => {
                st.index = Index::default();
                // Random bytes are normal on an empty server, not under a vault.
                if self.slots.info()?.init {
                    return Err(Halt::Damaged);
                }
                Ok(())
            }
            now if now.map(|c| (c, st.versions[c])) == before => Ok(()),
            _ => self.fold(st),
        }
    }

    fn fold(&self, st: &mut State) -> Step<()> {
        let Some(record) = st.record().cloned() else {
            return Ok(());
        };
        let segment_slots = record.segment_slots();
        let mut index = Index::default();
        for seg in &record.segs {
            if !st.segments.contains_key(seg) {
                let ops = self.read_segment(seg, &record)?;
                st.segments.insert(seg.clone(), ops);
            }
            let damaged = |_| Halt::Damaged;
            index
                .apply(&st.segments[seg], &segment_slots)
                .map_err(damaged)?;
        }
        let ok = index
            .apply(&record.tail, &segment_slots)
            .and_then(|()| index.check(record.gen, record.prev.is_some()));
        ok.map_err(|_| Halt::Damaged)?;
        st.segments.retain(|s, _| record.segs.contains(s));
        st.index = index;
        Ok(())
    }

    fn key_for(&self, gen: u64, record: &Record) -> LinkKey {
        match &record.prev {
            Some(prev) if gen < record.gen => LinkKey::restore(**prev),
            _ => LinkKey::restore(*self.key.expose_for_keychain()),
        }
    }

    fn read_segment(&self, seg: &[PackRef], record: &Record) -> Step<Vec<Op>> {
        let mut parts = Vec::new();
        for p in seg {
            let (data, _) = self.slots.read(p.slot)?;
            let key = self.key_for(p.gen, record);
            let plain = open_pack(&data, PackKind::Index, p.slot, &p.id, &key);
            parts.push(plain.ok_or(Halt::Damaged)?);
        }
        join_segment(&parts).map_err(|_| Halt::Damaged)
    }

    /// Writes a new record made by `change` from the current one, again from the newest one if
    /// another device was faster. `None` from `change`: nothing to write.
    fn commit(
        &self,
        st: &mut State,
        mut change: impl FnMut(&Self, &mut State, Record) -> Step<Option<(Record, HeaderExtra)>>,
    ) -> Step<bool> {
        for _ in 0..COMMIT_TRIES {
            let base = st.record().cloned().unwrap_or_default();
            let seq = base.seq + 1;
            let Some((mut new, extra)) = change(self, st, base)? else {
                return Ok(false);
            };
            new.seq = seq;
            for r in new.res.iter_mut().filter(|r| r.dev == self.tag) {
                r.until = self.slots.now() + RESERVED_MS;
            }
            let slot = new.slot();
            let plain = new.plain()?;
            let region = Record::seal(&plain, slot, &self.key, &mut OsRandom)?;
            let expected = match st.versions[slot as usize] {
                Some(v) => v,
                None => self.slots.stat(slot, 1)?[0],
            };
            match self.slots.write(slot, &expected, region, extra) {
                Ok(version) => {
                    let slot = slot as usize;
                    st.versions[slot] = Some(version);
                    st.copies[slot] = Some(Copy { record: new, plain });
                    st.current = Some(slot);
                    self.fold(st)?;
                    return Ok(true);
                }
                Err(ServerError::Stale(_)) => {
                    self.refresh(st)?;
                    // Our own write whose answer got lost?
                    let current = st.current.and_then(|c| st.copies[c].as_ref());
                    if current.is_some_and(|c| c.plain == plain) {
                        return Ok(true);
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
        Err(Halt::Busy)
    }

    // MARK: Slots for new packs

    /// Reserves `wish` more slots, or the last ones that are free if those are at least `least`.
    /// Their versions are read before the record is written that makes them ours.
    fn reserve(&self, st: &mut State, least: usize, wish: usize) -> Step<()> {
        loop {
            let open = self.slots.info()?.open.ok_or(ServerError::Locked)?;
            let mut missing = 0;
            let mut got = BTreeMap::new();
            self.commit(st, |me, st, mut new| {
                got.clear();
                let free = |st: &State, new: &Record| {
                    let mut used: BTreeSet<u64> = [0, 1].into();
                    used.extend(st.index.packs.keys());
                    used.extend(new.segment_slots());
                    used.extend(new.res.iter().flat_map(|r| &r.slots));
                    let free: Vec<u64> = (2..open.slots).filter(|s| !used.contains(s)).collect();
                    free
                };
                let mut list = free(st, &new);
                if list.len() < least {
                    // Devices that have not come back.
                    let now = me.slots.now();
                    new.res.retain(|r| r.dev == me.tag || r.until > now);
                    if new.lease.as_ref().is_some_and(|l| l.until <= now) {
                        new.lease = None;
                    }
                    list = free(st, &new);
                }
                if list.len() < least {
                    missing = wish - list.len();
                    return Ok(None);
                }
                list.truncate(wish);
                got = me.versions(&list)?;
                let own = new.res.iter_mut().find(|r| r.dev == me.tag);
                match own {
                    Some(r) => r.slots.extend(&list),
                    None => new.res.push(Reservation {
                        dev: me.tag,
                        slots: list.into_iter().collect(),
                        until: 0,
                    }),
                }
                Ok(Some((new, HeaderExtra::default())))
            })?;
            if missing == 0 {
                st.pending.slots.append(&mut got);
                return Ok(());
            }
            let needed = open.slots + missing as u64;
            self.grow(needed, size_for(needed, open.slots, open.reserved))?;
        }
    }

    /// Slots this device had reserved before it was interrupted. The record is read after the
    /// versions: what it still gives us then, nobody else has touched.
    fn adopt(&self, st: &mut State) -> Step<()> {
        let own = |st: &State| {
            let r = st.record()?.res.iter().find(|r| r.dev == self.tag)?;
            Some(r.slots.clone())
        };
        let Some(before) = own(st) else {
            return Ok(());
        };
        let versions = self.versions(&before.into_iter().collect::<Vec<_>>())?;
        self.refresh(st)?;
        let mut still = own(st).unwrap_or_default();
        // what has arrived is not overwritten
        let kept = |s: &u64| {
            st.resume
                .packs
                .get(s)
                .is_some_and(|p| p.version == versions.get(s).copied())
        };
        still.retain(|s| !kept(s) && !st.pending.written.contains_key(s));
        let kept = versions.into_iter().filter(|(s, _)| still.contains(s));
        st.pending.slots.extend(kept);
        Ok(())
    }

    fn versions(&self, slots: &[u64]) -> Step<BTreeMap<u64, Version>> {
        let mut out = BTreeMap::new();
        let mut rest = slots;
        while let Some(&first) = rest.first() {
            // neighbours in one request
            let same = |i: &usize| rest[*i] == first + *i as u64;
            let n = (0..rest.len().min(4096)).take_while(same).count();
            let versions = self.slots.stat(first, n as u64)?;
            out.extend((first..).zip(versions));
            rest = &rest[n..];
        }
        Ok(out)
    }

    fn grow(&self, needed: u64, target: u64) -> Step<()> {
        match self.slots.grow(target) {
            // another device has asked for more
            Ok(_) | Err(ServerError::NotAllowed) => {}
            Err(e) => return Err(e.into()),
        }
        let (mut last, mut since) = (0, Instant::now());
        loop {
            let slots = self.slots.info()?.open.ok_or(ServerError::Locked)?.slots;
            if slots >= needed {
                return Ok(());
            }
            if slots > last {
                (last, since) = (slots, Instant::now());
            } else if since.elapsed() > GROW_PATIENCE {
                return Err(ServerError::Unavailable.into());
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    fn take_slot(&self, st: &mut State) -> Step<(u64, Version)> {
        if st.pending.slots.is_empty() && st.pending.reserved == 0 {
            self.adopt(st)?;
        }
        if st.pending.slots.is_empty() {
            let n = (2usize << st.pending.reserved.min(3)).min(BATCH_MAX);
            self.reserve(st, 1, n)?;
        }
        st.pending.reserved += 1;
        st.pending.slots.pop_first().ok_or(Halt::Lost)
    }

    /// Writes a pack into a reserved slot. Returns its id and the new version of the slot.
    fn write_pack(
        &self,
        kind: PackKind,
        (slot, version): (u64, Version),
        plain: Vec<u8>,
    ) -> Step<(Id, Version)> {
        let id: Id = rng::array(&mut OsRandom)?;
        let data = seal_pack(plain, kind, slot, &id, &self.key, &mut OsRandom)?;
        match self
            .slots
            .write(slot, &version, data, HeaderExtra::default())
        {
            Ok(v) => Ok((id, v)),
            Err(ServerError::Stale(_)) => Err(Halt::Lost),
            Err(e) => Err(e.into()),
        }
    }

    // MARK: Uploading

    fn add(&self, st: &mut State, id: Id, src: &Path) -> Step<()> {
        let mut file = File::open(src)?;
        let extents = self.arrived(st, &id, file.metadata()?.len())?;
        let size = extents.iter().map(|e| e.len).sum();
        file.seek(SeekFrom::Start(size))?;
        st.pending.current = Some(Put {
            id,
            src: src.to_owned(),
            size,
            extents,
        });
        loop {
            if st.pending.open.len() == PACK_PLAIN {
                self.close_pack(st)?;
                if self.uploads.is_some() {
                    self.remember(&self.reached(st));
                }
            }
            let off = st.pending.open.len();
            let mut room = (&mut file).take((PACK_PLAIN - off) as u64);
            let n = room.read_to_end(&mut st.pending.open)? as u64;
            if n == 0 {
                break;
            }
            let slot = match st.pending.open_slot {
                Some((slot, _)) => slot,
                None => {
                    let taken = self.take_slot(st)?;
                    st.pending.open_slot = Some(taken);
                    taken.0
                }
            };
            let off = off as u64;
            let put = st.pending.current.as_mut().ok_or(Halt::Lost)?;
            put.extents.push(Extent { slot, off, len: n });
            put.size += n;
        }
        let put = st.pending.current.take();
        st.pending.puts.extend(put);
        Ok(())
    }

    fn close_pack(&self, st: &mut State) -> Step<()> {
        let plain = std::mem::take(&mut st.pending.open);
        if let Some(at) = st.pending.open_slot.take() {
            let written = self.write_pack(PackKind::Data, at, plain)?;
            st.pending.written.insert(at.0, written);
        }
        Ok(())
    }

    /// Makes what has been uploaded and deleted valid. `last`: everything, and the rest of the
    /// reservation goes back; otherwise only objects whose packs are written.
    fn commit_pending(&self, st: &mut State, last: bool) -> Step<()> {
        if last {
            self.close_pack(st)?;
        }
        // versions of index packs written by an attempt that did not get through
        let mut spare: BTreeMap<u64, Version> = BTreeMap::new();
        loop {
            let mut freed = BTreeMap::new();
            let mut done: Vec<Id> = Vec::new();
            let mut packs: BTreeMap<u64, Id> = BTreeMap::new();
            let mut segment: Vec<u64> = Vec::new();
            let result = self.commit(st, |me, st, mut new| {
                st.pending.slots.append(&mut spare);
                segment.clear();
                let own: BTreeSet<u64> = new
                    .res
                    .iter()
                    .find(|r| r.dev == me.tag)
                    .map(|r| r.slots.clone())
                    .unwrap_or_default();
                let p = &st.pending;
                let held = p.written.keys().chain(p.slots.keys());
                let held = held.chain(p.open_slot.iter().map(|(s, _)| s));
                if held.into_iter().any(|s| !own.contains(s)) {
                    return Err(Halt::Lost);
                }
                for (slot, id) in &p.committed {
                    if st.index.packs.get(slot).map(|(i, _)| i) != Some(id) {
                        return Err(Halt::Lost);
                    }
                }
                let ready = |put: &&Put| {
                    let there = |s: &u64| p.written.contains_key(s) || p.committed.contains_key(s);
                    last || put.extents.iter().all(|e| there(&e.slot))
                };
                let puts: Vec<&Put> = p.puts.iter().filter(ready).collect();
                done = puts.iter().map(|p| p.id).collect();
                // an object that another device has brought meanwhile is not needed twice
                let news: Vec<&Put> = puts
                    .into_iter()
                    .filter(|p| !st.index.objects.contains_key(&p.id))
                    .collect();
                let touched: BTreeSet<u64> = news
                    .iter()
                    .flat_map(|p| p.extents.iter().map(|e| e.slot))
                    .collect();
                packs = p
                    .written
                    .iter()
                    .filter(|(s, _)| touched.contains(s))
                    .map(|(s, (i, _))| (*s, *i))
                    .collect();
                let mut ops: Vec<Op> = packs
                    .iter()
                    .map(|(slot, id)| Op::Pack {
                        slot: *slot,
                        id: *id,
                        gen: new.gen,
                    })
                    .collect();
                let modified = me.slots.now();
                ops.extend(news.iter().map(|p| Op::Put {
                    id: p.id,
                    object: Object {
                        size: p.size,
                        modified,
                        extents: p.extents.clone(),
                    },
                }));
                let (dels, frees) = deletions(&st.index, &p.dels);
                ops.extend(dels.into_iter().map(|id| Op::Del { id }));
                ops.extend(frees.iter().map(|slot| Op::Free { slot: *slot }));
                let known = st.index.devices.get(&me.tag);
                let device = (me.device.model.clone(), me.device.name.clone());
                if last && known != Some(&device) && (!ops.is_empty() || known.is_none()) {
                    ops.push(Op::Dev {
                        tag: me.tag,
                        model: device.0,
                        name: device.1,
                    });
                }
                // before the commit: afterwards the slots may belong to somebody else
                freed = me.versions(&frees)?;

                let mut extra = HeaderExtra::default();
                if st.entry_stale {
                    extra.entry = me.entry_for(st, new.vault_zev.as_deref())?;
                }
                if ops.is_empty() && own.is_empty() && extra.entry.is_none() {
                    return Ok(None);
                }
                new.tail.extend(ops);
                if encode_ops(&new.tail)?.len() > TAIL_MAX {
                    let refs = me.write_segment(st, &new, &mut spare)?;
                    segment = refs.iter().map(|r| r.slot).collect();
                    st.segments
                        .insert(refs.clone(), std::mem::take(&mut new.tail));
                    new.segs.push(refs);
                }
                new.res.retain_mut(|r| {
                    if r.dev == me.tag {
                        let gone = |s: &u64| packs.contains_key(s) || segment.contains(s);
                        let kept = |s: &u64| st.resume.packs.contains_key(s);
                        r.slots.retain(|s| (!last || kept(s)) && !gone(s));
                    }
                    !r.slots.is_empty()
                });
                Ok(Some((new, extra)))
            });
            match result {
                Err(Halt::NeedSlots(n)) => {
                    st.pending.slots.append(&mut spare);
                    self.reserve(st, n, n)?;
                    continue;
                }
                Err(e) => return Err(e),
                Ok(_) => {}
            }
            st.entry_stale = false;
            if last {
                st.pending = Pending::default();
            } else {
                let p = &mut st.pending;
                p.puts.retain(|p| !done.contains(&p.id));
                for (slot, id) in packs {
                    p.written.remove(&slot);
                    p.committed.insert(slot, id);
                }
                // only packs that objects still on their way reach into
                let reach: BTreeSet<u64> = p
                    .puts
                    .iter()
                    .flat_map(|p| p.extents.iter().map(|e| e.slot))
                    .collect();
                p.committed.retain(|s, _| reach.contains(s));
            }
            self.scrub(&freed);
            return Ok(());
        }
    }

    /// Writes `new.tail` as a segment into reserved slots; the slots used go to `spare` with
    /// their new versions, in case the record does not get through.
    fn write_segment(
        &self,
        st: &mut State,
        new: &Record,
        spare: &mut BTreeMap<u64, Version>,
    ) -> Step<Vec<PackRef>> {
        let parts = split_segment(&new.tail)?;
        if st.pending.slots.len() < parts.len() {
            return Err(Halt::NeedSlots(parts.len() - st.pending.slots.len()));
        }
        let mut refs = Vec::new();
        for plain in parts {
            let at = st.pending.slots.pop_first().ok_or(Halt::Lost)?;
            let (id, version) = self.write_pack(PackKind::Index, at, plain)?;
            spare.insert(at.0, version);
            refs.push(PackRef {
                slot: at.0,
                id,
                gen: new.gen,
            });
        }
        Ok(refs)
    }

    /// Overwrites slots that nobody needs any more. Best effort: in another version than before
    /// the commit they belong to somebody else already.
    fn scrub(&self, slots: &BTreeMap<u64, Version>) {
        for (slot, version) in slots {
            if matches!(
                self.slots.scrub(*slot, version),
                Err(ServerError::Unavailable)
            ) {
                return;
            }
        }
    }

    /// One segment instead of many.
    fn checkpoint(&self, st: &mut State) -> Step<()> {
        let ops = st.index.checkpoint();
        let parts = split_segment(&ops)?.len();
        self.reserve(st, parts, parts)?;
        let mut old = BTreeMap::new();
        let mut spare = BTreeMap::new();
        self.commit(st, |me, st, mut new| {
            st.pending.slots.append(&mut spare);
            let own = new.res.iter().find(|r| r.dev == me.tag);
            let held = st.pending.slots.keys();
            if !own.is_some_and(|r| held.clone().all(|s| r.slots.contains(s))) {
                return Err(Halt::Lost);
            }
            let slots: Vec<u64> = new.segment_slots().into_iter().collect();
            old = me.versions(&slots)?;
            new.tail = st.index.checkpoint();
            let refs = me.write_segment(st, &new, &mut spare)?;
            st.segments
                .insert(refs.clone(), std::mem::take(&mut new.tail));
            new.segs = vec![refs];
            new.res.retain(|r| r.dev != me.tag);
            Ok(Some((new, HeaderExtra::default())))
        })?;
        st.pending = Pending::default();
        self.scrub(&old);
        Ok(())
    }

    /// Puts the live pieces of half empty packs together in new ones and frees the old (sync.md
    /// §12.6). Like every other change it counts only with the record, so an interruption leaves
    /// everything where it was.
    fn compact(&self, st: &mut State) -> Step<()> {
        let candidates = half_empty(&st.index);
        if candidates.is_empty() {
            return Ok(());
        }
        // One device at a time; two would only do the same work.
        let mut ours = false;
        self.commit(st, |me, _, mut new| {
            let now = me.slots.now();
            let held = new.lease.as_ref();
            ours = held.is_none_or(|l| l.dev == me.tag || l.until <= now);
            new.lease = Some(Lease {
                dev: me.tag,
                until: now + LEASE_MS,
                kind: LEASE_COMPACT,
            });
            Ok(ours.then_some((new, HeaderExtra::default())))
        })?;
        if !ours {
            return Ok(());
        }

        // The pieces in the order they have, packed densely.
        let mut pieces: Vec<Extent> = st
            .index
            .objects
            .values()
            .flat_map(|o| &o.extents)
            .filter(|e| candidates.contains_key(&e.slot))
            .cloned()
            .collect();
        pieces.sort_unstable_by_key(|e| (e.slot, e.off));
        let total: u64 = pieces.iter().map(|e| e.len).sum();
        let targets = (total as usize).div_ceil(PACK_PLAIN);
        if targets > 0 {
            self.reserve(st, targets, targets)?;
        }
        let record = st.record().cloned().ok_or(Halt::Damaged)?;
        let mut moved: BTreeMap<(u64, u64), Vec<Extent>> = BTreeMap::new();
        let mut source: Option<(u64, Zeroizing<Vec<u8>>)> = None;
        for piece in &pieces {
            if source.as_ref().is_none_or(|(slot, _)| *slot != piece.slot) {
                let (id, gen) = candidates[&piece.slot];
                let (data, _) = self.slots.read(piece.slot)?;
                let key = self.key_for(gen, &record);
                let plain = open_pack(&data, PackKind::Data, piece.slot, &id, &key);
                source = Some((
                    piece.slot,
                    Zeroizing::new(plain.ok_or(Halt::Damaged)?.to_vec()),
                ));
            }
            let plain = &source.as_ref().ok_or(Halt::Damaged)?.1;
            let mut rest = &plain[piece.off as usize..(piece.off + piece.len) as usize];
            while !rest.is_empty() {
                if st.pending.open.len() == PACK_PLAIN {
                    self.close_pack(st)?;
                }
                let slot = match st.pending.open_slot {
                    Some((slot, _)) => slot,
                    None => {
                        let at = st.pending.slots.pop_first().ok_or(Halt::Lost)?;
                        st.pending.open_slot = Some(at);
                        at.0
                    }
                };
                let off = st.pending.open.len();
                let n = rest.len().min(PACK_PLAIN - off);
                st.pending.open.extend_from_slice(&rest[..n]);
                rest = &rest[n..];
                let new = Extent {
                    slot,
                    off: off as u64,
                    len: n as u64,
                };
                moved.entry((piece.slot, piece.off)).or_default().push(new);
            }
        }
        self.close_pack(st)?;

        let mut spare: BTreeMap<u64, Version> = BTreeMap::new();
        loop {
            let mut freed = BTreeMap::new();
            let result = self.commit(st, |me, st, mut new| {
                st.pending.slots.append(&mut spare);
                let own = new.res.iter().find(|r| r.dev == me.tag);
                let own = own.map(|r| r.slots.clone()).unwrap_or_default();
                let p = &st.pending;
                if p.written
                    .keys()
                    .chain(p.slots.keys())
                    .any(|s| !own.contains(s))
                {
                    return Err(Halt::Lost);
                }
                // Others may have freed a pack meanwhile, and filled its slot with another one.
                let mut moved = moved.clone();
                moved.retain(|(slot, _), _| {
                    let now = st.index.packs.get(slot).map(|(id, _)| id);
                    now == candidates.get(slot).map(|(id, _)| id)
                });
                let mut puts = Vec::new();
                for (id, object) in &st.index.objects {
                    let mut object = object.clone();
                    if replace(&mut object.extents, &moved) {
                        puts.push((*id, object));
                    }
                }
                let reached: BTreeSet<u64> = puts
                    .iter()
                    .flat_map(|(_, o)| o.extents.iter().map(|e| e.slot))
                    .collect();
                let packs = p.written.iter().filter(|(s, _)| reached.contains(s));
                let mut ops: Vec<Op> = packs
                    .map(|(slot, (id, _))| Op::Pack {
                        slot: *slot,
                        id: *id,
                        gen: new.gen,
                    })
                    .collect();
                let mut after = st.index.clone();
                ops.extend(puts.into_iter().map(|(id, object)| {
                    after.objects.insert(id, object.clone());
                    Op::Put { id, object }
                }));
                let live = after.live();
                let empty = |(slot, (id, _)): &(&u64, &(Id, u64))| {
                    live.get(slot) == Some(&0)
                        && st.index.packs.get(slot).map(|(now, _)| now) == Some(id)
                };
                let frees: Vec<u64> = candidates.iter().filter(empty).map(|(s, _)| *s).collect();
                freed = me.versions(&frees)?;
                ops.extend(frees.iter().map(|slot| Op::Free { slot: *slot }));
                new.tail.extend(ops);
                if encode_ops(&new.tail)?.len() > TAIL_MAX {
                    let refs = me.write_segment(st, &new, &mut spare)?;
                    st.segments
                        .insert(refs.clone(), std::mem::take(&mut new.tail));
                    new.segs.push(refs);
                }
                new.res.retain(|r| r.dev != me.tag);
                new.lease = None;
                Ok(Some((new, HeaderExtra::default())))
            });
            match result {
                Err(Halt::NeedSlots(n)) => {
                    st.pending.slots.append(&mut spare);
                    self.reserve(st, n, n)?;
                }
                Err(e) => return Err(e),
                Ok(_) => {
                    st.pending = Pending::default();
                    self.scrub(&freed);
                    return Ok(());
                }
            }
        }
    }

    /// Uploads `puts` again after the slots were lost, or runs `f` first.
    fn surviving_loss(
        &self,
        st: &mut State,
        mut extra: Option<(Id, PathBuf)>,
        f: impl Fn(&Self, &mut State) -> Step<()>,
    ) -> Step<()> {
        for _ in 0..LOST_TRIES {
            let result = match extra.take() {
                Some((id, src)) => self.add(st, id, &src).map_err(|e| (e, Some((id, src)))),
                None => Ok(()),
            };
            let result = result.and_then(|()| f(self, st).map_err(|e| (e, None)));
            let (err, unfinished) = match result {
                Ok(()) => return Ok(()),
                Err(e) => e,
            };
            if !matches!(err, Halt::Lost) {
                return Err(err);
            }
            let old = std::mem::take(&mut st.pending);
            st.pending.dels = old.dels;
            self.refresh(st)?;
            let again = old.puts.into_iter().map(|p| (p.id, p.src));
            let mut again: Vec<(Id, PathBuf)> = again.chain(unfinished).collect();
            extra = again.pop();
            for (id, src) in again {
                match self.add(st, id, &src) {
                    Err(Halt::Lost) => return Err(Halt::Busy),
                    r => r?,
                }
            }
        }
        Err(Halt::Busy)
    }

    // MARK: Entry block

    fn entry_for(&self, st: &mut State, vault_zev: Option<&[u8]>) -> Step<Option<Vec<u8>>> {
        let Some(header) = vault_zev else {
            return Ok(Some(Vec::new()));
        };
        // Sealed under the key of one vault: never mix it with the header of another.
        let own = st
            .own_entry
            .as_ref()
            .filter(|e| same_vault(&e[..HEADER_LEN], header));
        if let Some(own) = own {
            return Ok(Some([header, &own[HEADER_LEN..]].concat()));
        }
        if st.sealed.is_none() {
            st.sealed = self.slots.entry()?.map(|e| e[HEADER_LEN..].to_vec());
        }
        let sealed = st.sealed.as_ref().ok_or(Halt::Local)?;
        Ok(Some([header, sealed].concat()))
    }

    // MARK: Downloading

    fn part(&self, id: &Id) -> PathBuf {
        self.dir.join(hex_id(id))
    }

    /// Reads one pack and puts its pieces into all objects that are wanted from it, so that no
    /// pack is read twice.
    fn fetch_pack(&self, st: &mut State, slot: u64, id: &Id) -> Step<()> {
        let (pack_id, gen) = *st.index.packs.get(&slot).ok_or(Halt::Damaged)?;
        let record = st.record().cloned().ok_or(Halt::Damaged)?;
        let (data, _) = self.slots.read(slot)?;
        let key = self.key_for(gen, &record);
        let plain = open_pack(&data, PackKind::Data, slot, &pack_id, &key).ok_or(Halt::Damaged)?;
        drop(data);
        let mut takers = st.by_slot.remove(&slot).unwrap_or_default();
        takers.insert(*id);
        std::fs::create_dir_all(&self.dir)?;
        for id in takers {
            let Some(object) = st.index.objects.get(&id) else {
                continue;
            };
            let missing = st.parts.entry(id).or_insert_with(|| {
                // pieces of an earlier try are written again
                let _ = std::fs::remove_file(self.part(&id));
                object.extents.iter().map(|e| e.slot).collect()
            });
            if !missing.contains(&slot) {
                continue;
            }
            let mut file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(self.part(&id))?;
            let mut at = 0;
            for e in &object.extents {
                if e.slot == slot {
                    file.seek(SeekFrom::Start(at))?;
                    file.write_all(&plain[e.off as usize..(e.off + e.len) as usize])?;
                }
                at += e.len;
            }
            missing.remove(&slot);
        }
        Ok(())
    }

    fn get(&self, st: &mut State, id: &Id, dest: &Path) -> Step<()> {
        for retry in [true, false] {
            let object = st.index.objects.get(id).cloned().ok_or(Halt::NotFound)?;
            let slots: BTreeSet<u64> = object.extents.iter().map(|e| e.slot).collect();
            let mut result = Ok(());
            for slot in slots {
                if st.parts.get(id).is_none_or(|m| m.contains(&slot)) {
                    result = self.fetch_pack(st, slot, id);
                    if result.is_err() {
                        break;
                    }
                }
            }
            match result {
                Ok(()) => {
                    let part = self.part(id);
                    st.parts.remove(id);
                    if std::fs::metadata(&part)?.len() != object.size {
                        return Err(Halt::Damaged);
                    }
                    std::fs::rename(&part, dest)?;
                    return Ok(());
                }
                // Another device may have moved the pack since the index was read.
                Err(Halt::Damaged) if retry => {
                    let old = st.record().map(|r| r.seq);
                    self.refresh(st)?;
                    if st.record().map(|r| r.seq) == old {
                        return Err(Halt::Damaged);
                    }
                    st.parts.clear();
                    self.plan(st);
                }
                Err(e) => return Err(e),
            }
        }
        Err(Halt::Damaged)
    }

    /// Which wanted object needs which pack.
    fn plan(&self, st: &mut State) {
        st.by_slot.clear();
        for id in &st.wanted {
            for e in st.index.objects.get(id).iter().flat_map(|o| &o.extents) {
                st.by_slot.entry(e.slot).or_default().insert(*id);
            }
        }
    }

    /// Empties the container for another vault, or for this one once more.
    fn wipe(&self, st: &mut State) -> Step<()> {
        match self.refresh(st) {
            Ok(()) | Err(Halt::Damaged) => {}
            Err(e) => return Err(e),
        }
        let mut old = BTreeMap::new();
        self.commit(st, |me, st, base| {
            let mut used = st.used_slots();
            used.retain(|s| *s >= 2);
            old = me.versions(&used.into_iter().collect::<Vec<_>>())?;
            let new = Record {
                gen: base.gen,
                ..Record::default()
            };
            let extra = HeaderExtra {
                entry: Some(Vec::new()),
                access: None,
            };
            Ok(Some((new, extra)))
        })?;
        st.pending = Pending::default();
        st.resume = Resume::default();
        self.remember(&st.resume);
        st.entry_stale = false;
        st.sealed = None;
        self.scrub(&old);
        Ok(())
    }
}

/// Data packs that are at most half full, if putting them together is worth it: a quarter of all
/// space is dead, and at least one pack gets free.
fn half_empty(index: &Index) -> BTreeMap<u64, (Id, u64)> {
    let live = index.live();
    let size = PACK_PLAIN as u64;
    let used: u64 = live.values().sum();
    let all = size * live.len() as u64;
    let half = live.iter().filter(|(_, n)| 2 * **n <= size);
    let some: Vec<(u64, u64)> = half.take(COMPACT_MAX).map(|(s, n)| (*s, *n)).collect();
    let after = some.iter().map(|(_, n)| n).sum::<u64>().div_ceil(size);
    if 4 * (all - used) < all || some.len() < COMPACT_MIN || after >= some.len() as u64 {
        return BTreeMap::new();
    }
    some.iter().map(|(s, _)| (*s, index.packs[s])).collect()
}

/// Puts the new pieces in place of the moved ones. True if there was one.
fn replace(extents: &mut Vec<Extent>, moved: &BTreeMap<(u64, u64), Vec<Extent>>) -> bool {
    if !extents.iter().any(|e| moved.contains_key(&(e.slot, e.off))) {
        return false;
    }
    let mut out: Vec<Extent> = Vec::new();
    for e in extents.drain(..) {
        let same = std::slice::from_ref(&e);
        for e in moved.get(&(e.slot, e.off)).map_or(same, |new| new) {
            match out.last_mut() {
                // neighbours become one piece
                Some(last) if last.slot == e.slot && last.off + last.len == e.off => {
                    last.len += e.len;
                }
                _ => out.push(*e),
            }
        }
    }
    *extents = out;
    true
}

/// Deleted objects that the index still has, and the data packs that are empty without them.
fn deletions(index: &Index, dels: &BTreeSet<Id>) -> (Vec<Id>, Vec<u64>) {
    let there: Vec<Id> = dels
        .iter()
        .filter(|id| index.objects.contains_key(*id))
        .copied()
        .collect();
    if there.is_empty() {
        return (there, Vec::new());
    }
    let mut live = index.live();
    let mut touched = BTreeSet::new();
    for e in there.iter().flat_map(|id| &index.objects[id].extents) {
        touched.insert(e.slot);
        if let Some(n) = live.get_mut(&e.slot) {
            *n -= e.len;
        }
    }
    let empty = touched.into_iter().filter(|s| live.get(s) == Some(&0));
    (there, empty.collect())
}

fn id_of(id: &str) -> Step<Id> {
    parse_id(id).ok_or(Halt::Local)
}

impl Remote for PackStore {
    fn account(&self) -> RemoteResult<Vec<u8>> {
        Ok(self.server_pk.to_vec())
    }

    fn header(&self) -> RemoteResult<Option<RemoteHeader>> {
        self.run(|st| {
            self.set_aside(st);
            st.broken = false;
            self.refresh(st)?;
            let Some((header, seq)) = st
                .record()
                .and_then(|r| Some((r.vault_zev.clone()?, r.vault_seq)))
            else {
                return Ok(None);
            };
            // The server can have died between the record and the block.
            let entry = self.slots.entry()?;
            let same = entry.as_deref().and_then(entry_header) == Some(&header[..]);
            if let Some(e) = entry {
                st.sealed = Some(e[HEADER_LEN..].to_vec());
            }
            let own = st.own_entry.as_ref();
            let sealed =
                st.sealed.is_some() || own.is_some_and(|e| same_vault(&e[..HEADER_LEN], &header));
            st.entry_stale = !same && sealed;
            Ok(Some(RemoteHeader {
                bytes: header,
                version: seq.to_string(),
                conflicts: Vec::new(),
            }))
        })
    }

    fn put_header(&self, bytes: &[u8], expected: Option<&str>) -> RemoteResult<PutHeader> {
        let result = self.run(|st| {
            let mut seq = 0;
            self.commit(st, |me, st, mut new| {
                let now = new.vault_zev.as_ref().map(|_| new.vault_seq.to_string());
                if now.as_deref() != expected {
                    return Err(Halt::HeaderChanged);
                }
                seq = new.seq + 1;
                new.vault_zev = Some(bytes.to_vec());
                new.vault_seq = seq;
                let extra = HeaderExtra {
                    entry: me.entry_for(st, Some(bytes))?,
                    access: None,
                };
                Ok(Some((new, extra)))
            })?;
            st.entry_stale = false;
            let version = seq.to_string();
            Ok(PutHeader::Done { version })
        });
        match result {
            // HeaderChanged, or too many others writing: the engine looks again
            Err(RemoteError::Busy) => Ok(PutHeader::Stale),
            r => r,
        }
    }

    fn delete_header(&self) -> RemoteResult<()> {
        self.run(|st| {
            self.refresh(st)?;
            self.commit(st, |_, _, mut new| {
                if new.vault_zev.take().is_none() {
                    return Ok(None);
                }
                new.vault_seq = new.seq + 1;
                let extra = HeaderExtra {
                    entry: Some(Vec::new()),
                    access: None,
                };
                Ok(Some((new, extra)))
            })
            .map(drop)
        })
    }

    fn list(&self) -> RemoteResult<Vec<RemoteObject>> {
        self.run(|st| {
            if st.versions[0].is_none() {
                self.refresh(st)?;
            }
            let object = |(id, o): (&Id, &Object)| RemoteObject {
                id: hex_id(id),
                size: o.size,
                modified_ms: o.modified,
            };
            Ok(st.index.objects.iter().map(object).collect())
        })
    }

    fn prefetch(&self, ids: &[String]) -> RemoteResult<()> {
        self.run(|st| {
            st.wanted = ids.iter().filter_map(|id| parse_id(id)).collect();
            let keep = st.wanted.clone();
            st.parts.retain(|id, _| keep.contains(id));
            for f in std::fs::read_dir(&self.dir).into_iter().flatten().flatten() {
                let id = f.file_name().to_str().and_then(parse_id);
                if !id.is_some_and(|id| st.parts.contains_key(&id)) {
                    let _ = std::fs::remove_file(f.path());
                }
            }
            self.plan(st);
            for (slot, ids) in &mut st.by_slot {
                let parts = &st.parts;
                ids.retain(|id| parts.get(id).is_none_or(|m| m.contains(slot)));
            }
            Ok(())
        })
    }

    fn download(&self, id: &str, dest: &Path) -> RemoteResult<()> {
        self.run(|st| {
            let id = id_of(id)?;
            self.get(st, &id, dest)?;
            st.wanted.remove(&id);
            Ok(())
        })
    }

    /// Valid only after `flush`.
    fn upload(&self, id: &str, src: &Path) -> RemoteResult<()> {
        self.run(|st| {
            let id = id_of(id)?;
            let pending = st.pending.puts.iter().any(|p| p.id == id);
            if pending || st.index.objects.contains_key(&id) {
                return Ok(());
            }
            self.surviving_loss(st, Some((id, src.to_owned())), |me, st| {
                match st.pending.written.len() >= PACKS_PER_COMMIT {
                    true => me.commit_pending(st, false),
                    false => Ok(()),
                }
            })
        })
    }

    /// Takes effect with `flush`.
    fn delete(&self, id: &str) -> RemoteResult<()> {
        self.run(|st| {
            let id = id_of(id)?;
            if !st.index.objects.contains_key(&id) {
                return Err(Halt::NotFound);
            }
            st.pending.dels.insert(id);
            Ok(())
        })
    }

    fn marker(&self) -> RemoteResult<Option<Vec<u8>>> {
        self.run(|st| {
            self.set_aside(st);
            st.broken = false;
            match self.refresh(st) {
                // after a purge the link key is void and only the order is left
                Err(Halt::Server(ServerError::Locked)) => match self.slots.purge_order()? {
                    Some(order) => Ok(Some(order)),
                    None => Err(ServerError::Locked.into()),
                },
                r => r.map(|()| st.record().and_then(|r| r.end.clone())),
            }
        })
    }

    fn put_marker(&self, bytes: &[u8]) -> RemoteResult<()> {
        self.run(|st| {
            self.refresh(st)?;
            self.commit(st, |_, _, mut new| {
                new.end = Some(bytes.to_vec());
                Ok(Some((new, HeaderExtra::default())))
            })
            .map(drop)
        })
    }

    fn purge(&self, order: &[u8]) -> RemoteResult<()> {
        self.run(|_| Ok(self.slots.purge(order)?))
    }

    fn clear(&self) -> RemoteResult<()> {
        self.run(|st| self.wipe(st))
    }

    fn reset(&self) -> RemoteResult<()> {
        self.run(|st| self.wipe(st))
    }

    fn flush(&self) -> RemoteResult<()> {
        self.run(|st| {
            if std::mem::take(&mut st.broken) {
                return Err(Halt::Busy);
            }
            self.surviving_loss(st, None, |me, st| me.commit_pending(st, true))?;
            self.remember(&st.resume);
            // Tidying up gives all slots back, also those of unfinished uploads.
            let many = st.record().is_some_and(|r| r.segs.len() > SEGMENTS_MAX);
            if many && st.resume.is_empty() {
                match self.checkpoint(st) {
                    // tidying up can wait for the next pass
                    Err(Halt::Lost | Halt::Busy) => st.pending = Pending::default(),
                    r => r?,
                }
            }
            Ok(())
        })
    }

    fn finish(&self) -> RemoteResult<()> {
        if self.compacts.load(Ordering::Relaxed) {
            // Only tidying up: what does not work out now can wait for another pass.
            let _ = self.run(|st| match st.resume.is_empty() && st.record().is_some() {
                true => self.compact(st),
                false => Ok(()),
            });
        }
        self.run(|st| {
            let report = Report {
                used: st.used_slots().len() as u64 * SLOT as u64,
                model: self.device.model.clone(),
                app: self.device.app.clone(),
                name: self.device.name.clone(),
            };
            // Everything is there: what is still set aside belongs to objects that are gone. The
            // next commit gives their slots back.
            if !st.resume.is_empty() {
                st.resume = Resume::default();
                self.remember(&st.resume);
            }
            self.slots.report(&report)?;
            self.slots.close();
            Ok(())
        })
    }
}

//! PackStore alone: whatever is interrupted, what the index names can be read, byte for byte.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use super::fake_slots::{Fault, MemorySlots};
use super::format::{Op, Record, PACK_PLAIN};
use super::keys::LinkKey;
use super::packstore::{DeviceInfo, PackStore};
use super::tests::stream;
use super::{ENTRY_LEN, HEADER_LEN, SLOT};
use crate::link::remote::{PutHeader, Remote, RemoteError};

const MB: usize = 1 << 20;

struct Device {
    store: PackStore,
    dir: tempfile::TempDir,
}

fn lk() -> LinkKey {
    LinkKey::restore([7; 32])
}

impl Device {
    fn new(slots: &MemorySlots, n: u8) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let device = DeviceInfo {
            public_key: [n; 32],
            model: "iPhone".into(),
            name: None,
            app: "1".into(),
        };
        let parts = dir.path().join("parts");
        let store = PackStore::new(Arc::new(slots.clone()), lk(), [1; 32], device, parts)
            .resuming(dir.path().join("resume"));
        store.set_entry(&[9; ENTRY_LEN]);
        Self { store, dir }
    }

    /// The app was ended and starts again.
    fn relaunch(self, slots: &MemorySlots, n: u8) -> Self {
        let mut new = Self::new(slots, n);
        let file = self.dir.path().join("resume");
        let info = DeviceInfo {
            public_key: [n; 32],
            model: "iPhone".into(),
            name: None,
            app: "1".into(),
        };
        let parts = self.dir.path().join("parts");
        new.store =
            PackStore::new(Arc::new(slots.clone()), lk(), [1; 32], info, parts).resuming(file);
        new.dir = self.dir;
        new
    }

    fn file(&self, id: u8, n: usize) -> PathBuf {
        let p = self.dir.path().join(format!("src-{id}-{n}"));
        if !p.exists() {
            std::fs::write(&p, content(id, n)).unwrap();
        }
        p
    }

    fn upload(&self, id: u8, n: usize) -> Result<(), RemoteError> {
        self.store.upload(&name(id), &self.file(id, n))
    }

    fn download(&self, id: &str) -> Result<Vec<u8>, RemoteError> {
        let dest = self.dir.path().join("got");
        self.store.download(id, &dest)?;
        let data = std::fs::read(&dest).unwrap();
        std::fs::remove_file(dest).unwrap();
        Ok(data)
    }
}

fn name(id: u8) -> String {
    hex::encode([id; 16])
}

/// Cheap, different for every object, not repeating at pack borders.
fn content(id: u8, n: usize) -> Vec<u8> {
    let seed = stream(&[id], 251);
    (0..n)
        .map(|i| seed[i % 251] ^ (i >> 8) as u8 ^ (i >> 16) as u8)
        .collect()
}

/// Version `b` of the header of one vault: the part that names the vault stays.
fn header(b: u8) -> Vec<u8> {
    let mut h = vec![9; HEADER_LEN];
    h[HEADER_LEN - 200..].fill(b);
    h
}

/// Server with a header, and the first device.
fn start(slots: usize) -> (MemorySlots, Device) {
    let s = MemorySlots::new(slots);
    let a = Device::new(&s, 1);
    assert_eq!(a.store.header().unwrap(), None);
    a.store.put_header(&header(1), None).unwrap();
    (s, a)
}

/// Reads everything with a fresh device and checks it against what the sizes promise.
fn check(s: &MemorySlots) -> BTreeMap<u8, u64> {
    let (count, fault) = {
        let mut d = s.disk();
        (d.count, d.fault.take())
    };
    let d = Device::new(s, 99);
    d.store.header().unwrap();
    let list = d.store.list().unwrap();
    let ids: Vec<String> = list.iter().map(|o| o.id.clone()).collect();
    d.store.prefetch(&ids).unwrap();
    s.disk().reads.clear();
    let mut out = BTreeMap::new();
    for o in list {
        let id = hex::decode(&o.id).unwrap()[0];
        let data = d.download(&o.id).unwrap();
        assert_eq!(data.len() as u64, o.size);
        assert!(data == content(id, data.len()), "object {id} is damaged");
        out.insert(id, o.size);
    }
    assert!(
        s.disk().reads.values().all(|n| *n == 1),
        "a pack read twice"
    );
    (s.disk().count, s.disk().fault) = (count, fault);
    out
}

fn record(s: &MemorySlots) -> Record {
    let d = s.disk();
    let open = |slot: u64| Record::open(d.data.get(&slot)?, slot, &lk()).map(|r| r.0);
    open(0)
        .into_iter()
        .chain(open(1))
        .max_by_key(|r| r.seq)
        .unwrap()
}

#[test]
fn objects_of_all_sizes_survive() {
    let (s, a) = start(128);
    let sizes = [
        (1, 200),
        (2, PACK_PLAIN - 100),
        (3, 2 * PACK_PLAIN + 5),
        (4, 127),
        (5, 3 * MB),
    ];
    for (id, n) in sizes {
        a.upload(id, n).unwrap();
        a.upload(id, n).unwrap(); // twice is once
    }
    assert!(check(&s).is_empty(), "nothing is valid before the commit");
    a.store.flush().unwrap();
    let want: BTreeMap<u8, u64> = sizes.iter().map(|(i, n)| (*i, *n as u64)).collect();
    assert_eq!(check(&s), want);
    assert!(record(&s).res.is_empty(), "nothing stays reserved");
    a.store.finish().unwrap();
    // two header slots and the packs
    assert_eq!(s.disk().reports, [(2 + 4) * SLOT as u64]);

    // deleting: gone at once, empty packs are overwritten, the others stay
    a.store.delete(&name(3)).unwrap();
    assert_eq!(check(&s).len(), 5, "not before the commit");
    a.store.flush().unwrap();
    assert_eq!(check(&s).keys().copied().collect::<Vec<_>>(), [1, 2, 4, 5]);
    assert!(s.disk().data.len() < 2 + 4);
    assert_eq!(a.store.delete(&name(3)), Err(RemoteError::NotFound));
    for id in [1, 2, 4, 5] {
        a.store.delete(&name(id)).unwrap();
    }
    a.store.flush().unwrap();
    assert!(check(&s).is_empty());
    assert_eq!(s.disk().data.len(), 2, "only the header slots are left");
}

#[test]
fn headers_are_compared_before_they_are_replaced() {
    let (s, a) = start(128);
    let b = Device::new(&s, 2);
    let h = b.store.header().unwrap().unwrap();
    assert_eq!(h.bytes, header(1));
    assert_eq!(
        a.store.put_header(&header(9), None).unwrap(),
        PutHeader::Stale
    );
    // objects of another device in between do not matter
    a.upload(1, 500).unwrap();
    a.store.flush().unwrap();
    let PutHeader::Done { version } = b.store.put_header(&header(2), Some(&h.version)).unwrap()
    else {
        panic!("stale");
    };
    assert_eq!(
        a.store.put_header(&header(3), Some(&h.version)).unwrap(),
        PutHeader::Stale
    );
    let now = a.store.header().unwrap().unwrap();
    assert_eq!((now.bytes, now.version), (header(2), version));
    // the entry block always carries the same header, the sealed key stays
    let entry = s.disk().entry.clone().unwrap();
    assert_eq!(entry[..HEADER_LEN], header(2));
    assert_eq!(entry[HEADER_LEN..], [9; ENTRY_LEN - HEADER_LEN]);

    // the server died between record and block: the next pass repairs it
    s.disk().entry = Some(vec![9; ENTRY_LEN]);
    let c = Device::new(&s, 3);
    c.store.header().unwrap();
    c.store.flush().unwrap();
    assert_eq!(s.disk().entry.as_ref().unwrap()[..HEADER_LEN], header(2));

    a.store.put_marker(&[5; 62]).unwrap();
    assert_eq!(b.store.marker().unwrap(), Some(vec![5; 62]));
    a.store.delete_header().unwrap();
    assert_eq!(b.store.header().unwrap(), None);
    assert_eq!(s.disk().entry, None);
    a.store.clear().unwrap();
    assert_eq!(b.store.marker().unwrap(), None);
    assert!(check(&s).is_empty());
}

#[test]
fn the_container_grows_or_says_that_it_is_full() {
    let (s, a) = start(4);
    for id in 1..=3 {
        a.upload(id, PACK_PLAIN).unwrap();
    }
    a.store.flush().unwrap();
    assert_eq!(s.disk().versions.len(), 128);
    assert_eq!(check(&s).len(), 3);

    let (s, a) = start(5);
    s.disk().limit = 5;
    a.upload(1, 1000).unwrap();
    a.upload(2, 2 * PACK_PLAIN).unwrap();
    assert_eq!(a.upload(3, 2 * PACK_PLAIN), Err(RemoteError::QuotaExceeded));
    // what had room is kept
    a.store.flush().unwrap();
    assert_eq!(check(&s).keys().copied().collect::<Vec<_>>(), [1, 2]);
    // and deleting makes room again
    a.store.delete(&name(2)).unwrap();
    a.store.flush().unwrap();
    a.upload(3, PACK_PLAIN).unwrap();
    a.store.flush().unwrap();
    assert_eq!(check(&s).keys().copied().collect::<Vec<_>>(), [1, 3]);
}

#[test]
fn many_small_commits_are_put_together() {
    let (s, a) = start(128);
    // each commit fills the tail, which becomes a segment now and then
    let dir = a.dir.path().to_owned();
    let small = dir.join("small");
    std::fs::write(&small, content(1, 200)).unwrap();
    let mut n = 0u32;
    let mut most = 0;
    while n < 6000 {
        for _ in 0..200 {
            let mut id = [0; 16];
            id[..4].copy_from_slice(&n.to_be_bytes());
            id[15] = 1;
            a.store.upload(&hex::encode(id), &small).unwrap();
            n += 1;
        }
        a.store.flush().unwrap();
        most = most.max(record(&s).segs.len());
    }
    assert!(most > 5 && most <= 17, "{most} segments");
    assert!(record(&s).res.is_empty());
    let b = Device::new(&s, 2);
    b.store.header().unwrap();
    let list = b.store.list().unwrap();
    assert_eq!(list.len(), n as usize);
    assert_eq!(b.download(&list[4321].id).unwrap(), content(1, 200));
}

/// What two devices do; `fault` hits one request. Returns the number of requests.
fn story(fault: Option<(u64, Fault)>) -> u64 {
    let (s, a) = start(128);
    let b = Device::new(&s, 2);
    s.disk().count = 0;
    s.disk().fault = fault;

    let mut on_server: BTreeSet<u8> = BTreeSet::new();
    let pass = |d: &Device, up: &[(u8, usize)], del: &[u8]| -> Result<(), RemoteError> {
        d.store.marker()?;
        d.store.header()?;
        d.store.list()?;
        for (id, n) in up {
            d.upload(*id, *n)?;
        }
        d.store.flush()?;
        for id in del {
            match d.store.delete(&name(*id)) {
                Ok(()) | Err(RemoteError::NotFound) => {}
                Err(e) => return Err(e),
            }
        }
        d.store.flush()?;
        d.store.finish()
    };
    let big = PACK_PLAIN + 3 * MB;
    type Pass<'a> = (&'a Device, &'a [(u8, usize)], &'a [u8]);
    let passes: [Pass; 4] = [
        (&a, &[(1, 4 * MB), (2, big), (3, 300)], &[]),
        (&b, &[(4, 2 * MB), (5, 500)], &[1]),
        (&a, &[(6, 700)], &[2, 3]),
        (&b, &[(7, big)], &[6]),
    ];
    for (d, up, del) in passes {
        // the app tries again at the next opportunity
        let mut tries = 0;
        while let Err(e) = pass(d, up, del) {
            assert_eq!(e, RemoteError::Unavailable, "{fault:?}");
            tries += 1;
            assert!(tries < 3, "{fault:?}");
            // in between: everything valid can be read, nothing confirmed is missing
            let there = check(&s);
            assert!(
                on_server
                    .iter()
                    .all(|id| there.contains_key(id) || del.contains(id)),
                "{fault:?}"
            );
        }
        on_server.extend(up.iter().map(|(id, _)| id));
        on_server.retain(|id| !del.contains(id));
        let there = check(&s);
        assert_eq!(there.keys().copied().collect::<BTreeSet<_>>(), on_server);
    }
    let count = s.disk().count;
    let r = record(&s);
    assert!(r.res.is_empty(), "slots stay reserved: {fault:?}");
    assert_eq!(s.disk().entry.as_ref().unwrap()[..HEADER_LEN], header(1));
    count
}

/// Every single request fails once, before and after the server has done it.
#[test]
fn interrupted_anywhere_nothing_is_lost() {
    let n = story(None);
    assert!(n > 40, "{n}");
    for at in 1..=n {
        for f in [Fault::Before, Fault::After] {
            story(Some((at, f)));
        }
    }
}

/// A device falls asleep in the middle of an upload; its reservation runs out and another device
/// takes the slots. When it wakes up it must not overwrite what is there now.
#[test]
fn a_device_that_slept_never_overwrites_others() {
    for asleep_after in 0..3 {
        let s = MemorySlots::new(8); // six slots for packs
        s.disk().limit = 8;
        let a = Device::new(&s, 1);
        a.store.header().unwrap();
        a.store.put_header(&header(1), None).unwrap();
        let b = Device::new(&s, 2);
        for id in 0..asleep_after {
            a.upload(1 + id, PACK_PLAIN + 10).unwrap();
        }
        a.upload(9, 1000).unwrap();
        s.pass_time(16 * 60 * 1000);

        b.store.header().unwrap();
        for id in 20..25 {
            b.upload(id, PACK_PLAIN).unwrap();
        }
        b.store.flush().unwrap();
        let of_b: Vec<u8> = (20..25).collect();
        assert_eq!(check(&s).keys().copied().collect::<Vec<_>>(), of_b);

        // A goes on where it was
        let r = a.upload(10, PACK_PLAIN).and_then(|()| a.store.flush());
        let there = check(&s);
        assert!(of_b.iter().all(|id| there.contains_key(id)));
        if r.is_ok() {
            assert!(there.contains_key(&9));
        }
    }
}

/// Scrubbing after a commit comes too late: the slot belongs to somebody else by then.
#[test]
fn late_scrubs_hit_nothing() {
    use super::packstore::Slots;
    struct Late(MemorySlots, std::sync::Mutex<Option<Device>>);
    impl Slots for Late {
        fn now(&self) -> u64 {
            Slots::now(&self.0)
        }
        fn info(&self) -> super::ServerResult<super::client::Info> {
            self.0.info()
        }
        fn entry(&self) -> super::ServerResult<Option<Vec<u8>>> {
            self.0.entry()
        }
        fn stat(&self, from: u64, n: u64) -> super::ServerResult<Vec<[u8; 16]>> {
            self.0.stat(from, n)
        }
        fn read(&self, slot: u64) -> super::ServerResult<(Vec<u8>, [u8; 16])> {
            self.0.read(slot)
        }
        fn write(
            &self,
            slot: u64,
            v: &[u8; 16],
            data: Vec<u8>,
            extra: super::client::HeaderExtra,
        ) -> super::ServerResult<[u8; 16]> {
            let written = self.0.write(slot, v, data, extra)?;
            // right after the commit another device fills the freed slot
            if let Some(b) = self.1.lock().unwrap().take_if(|_| slot < 2) {
                b.store.header().unwrap();
                b.upload(50, PACK_PLAIN).unwrap();
                b.store.flush().unwrap();
                let used = record(&self.0).tail.iter().any(|op| match op {
                    Op::Pack { slot, .. } => *slot == 2,
                    _ => false,
                });
                assert!(used, "the slot was not used again");
            }
            Ok(written)
        }
        fn scrub(&self, slot: u64, v: &[u8; 16]) -> super::ServerResult<[u8; 16]> {
            self.0.scrub(slot, v)
        }
        fn grow(&self, slots: u64) -> super::ServerResult<u64> {
            self.0.grow(slots)
        }
        fn report(&self, r: &super::client::Report) -> super::ServerResult<()> {
            self.0.report(r)
        }
        fn close(&self) {}
        fn purge(&self, order: &[u8]) -> super::ServerResult<()> {
            self.0.purge(order)
        }
        fn purge_order(&self) -> super::ServerResult<Option<Vec<u8>>> {
            self.0.purge_order()
        }
    }
    let (s, a) = start(128);
    a.upload(1, PACK_PLAIN).unwrap();
    a.store.flush().unwrap();
    let late = Late(s.clone(), std::sync::Mutex::new(Some(Device::new(&s, 2))));
    let dir = tempfile::tempdir().unwrap();
    let device = DeviceInfo {
        public_key: [3; 32],
        model: "iPad".into(),
        name: None,
        app: "1".into(),
    };
    let c = PackStore::new(Arc::new(late), lk(), [1; 32], device, dir.path().join("p"));
    c.header().unwrap();
    c.delete(&name(1)).unwrap();
    c.flush().unwrap();
    assert_eq!(check(&s).keys().copied().collect::<Vec<_>>(), [50]);
}

#[test]
fn a_server_restart_in_between_is_survived() {
    let (s, a) = start(128);
    a.upload(1, PACK_PLAIN + 50).unwrap();
    s.disk().epoch += 1; // all versions are new
    a.upload(2, PACK_PLAIN).unwrap();
    s.disk().epoch += 1;
    a.store.flush().unwrap();
    assert_eq!(check(&s).len(), 2);
}

#[test]
fn damage_is_noticed_and_repaired_by_uploading_again() {
    let (s, a) = start(128);
    a.upload(1, 5000).unwrap();
    a.store.flush().unwrap();
    let slot = *s.disk().data.keys().last().unwrap();
    assert!(slot >= 2);
    let flip = |slot: u64| {
        let mut d = s.disk();
        let mut data = d.data[&slot].to_vec();
        data[1000] ^= 1;
        d.data.insert(slot, Arc::new(data));
        d.versions[slot as usize] += 1;
    };
    flip(slot);
    let b = Device::new(&s, 2);
    b.store.header().unwrap();
    assert_eq!(b.download(&name(1)), Err(RemoteError::Damaged));
    // one copy of the record broken: the other, older one counts; both: damaged
    flip(0);
    assert!(b.store.header().unwrap().is_some());
    flip(1);
    assert_eq!(b.store.header(), Err(RemoteError::Damaged));
    a.store.reset().unwrap();
    assert_eq!(a.store.header().unwrap(), None);
    a.store.put_header(&header(4), None).unwrap();
    a.upload(1, 5000).unwrap();
    a.store.flush().unwrap();
    assert_eq!(check(&s).len(), 1);
}

/// Writes into pack slots so far; nothing is scrubbed in these tests.
fn writes(s: &MemorySlots) -> u64 {
    s.disk().versions[2..].iter().sum()
}

fn one_pass(d: &Device, up: &[(u8, usize)]) -> Result<(), RemoteError> {
    d.store.marker()?;
    d.store.header()?;
    for (id, n) in up {
        d.upload(*id, *n)?;
    }
    d.store.flush()?;
    d.store.finish()
}

/// A large video whose upload breaks at any request goes on where it was, also after the app was
/// ended, and is whole in the end.
#[test]
fn a_large_upload_goes_on_after_an_interruption() {
    let big = 3 * PACK_PLAIN + 3 * MB;
    let up = [(1, MB), (2, big), (3, 400)];
    let (s, a) = start(128);
    s.disk().count = 0;
    one_pass(&a, &up).unwrap();
    let n = s.disk().count;
    let needed = writes(&s);
    assert_eq!(needed, 4);
    for relaunch in [false, true] {
        for at in 1..=n {
            for f in [Fault::Before, Fault::After] {
                let (s, mut a) = start(128);
                s.disk().count = 0;
                s.disk().fault = Some((at, f));
                let failed = one_pass(&a, &up).is_err();
                if failed {
                    let there = check(&s);
                    assert!(there.keys().all(|id| [1, 2, 3].contains(id)));
                    if relaunch {
                        a = a.relaunch(&s, 1);
                    }
                    one_pass(&a, &up).unwrap();
                }
                let there = check(&s);
                assert_eq!(there.keys().copied().collect::<Vec<_>>(), [1, 2, 3]);
                // at most the pack under way, and one that holds the small ones again
                let again = writes(&s) - needed;
                assert!(again <= 2, "{again} more at {at} {f:?} {relaunch}");
                a.store.marker().unwrap();
                a.store.flush().unwrap();
                assert!(record(&s).res.is_empty(), "{at} {f:?}");
            }
        }
    }
}

/// While the upload waits, its reservation runs out and others need the space.
#[test]
fn an_upload_that_waited_too_long_starts_over_where_it_must() {
    let big = 3 * PACK_PLAIN;
    for (pause, taken) in [(false, false), (true, false), (true, true)] {
        let (s, a) = start(12);
        s.disk().limit = 128;
        let at = s.disk().count + 12;
        s.disk().fault = Some((at, Fault::Before));
        assert!(one_pass(&a, &[(2, big)]).is_err());
        let before = writes(&s);
        assert!(before >= 1, "something had arrived");
        if pause {
            s.pass_time(60 * 60_000);
        }
        if taken {
            let b = Device::new(&s, 2);
            one_pass(&b, &[(4, 9 * PACK_PLAIN)]).unwrap();
        }
        let from = writes(&s);
        one_pass(&a, &[(2, big)]).unwrap();
        let there = check(&s);
        assert!(there.contains_key(&2) && there.contains_key(&4) == taken);
        if !taken {
            assert!(writes(&s) - from < 4, "it went on");
        }
    }
}

/// Deleted before it was complete: its slots are given back.
#[test]
fn an_upload_that_is_not_wanted_any_more_frees_its_slots() {
    let (s, a) = start(128);
    let at = s.disk().count + 14;
    s.disk().fault = Some((at, Fault::Before));
    assert!(one_pass(&a, &[(2, 4 * PACK_PLAIN)]).is_err());
    assert!(!record(&s).res.is_empty());
    one_pass(&a, &[(3, 300)]).unwrap();
    one_pass(&a, &[]).unwrap();
    assert!(record(&s).res.is_empty());
    assert_eq!(check(&s).keys().copied().collect::<Vec<_>>(), [3]);
}

/// Many small passes and deletions leave packs that are mostly empty.
fn scattered(s: &MemorySlots, a: &Device) {
    a.store.set_compacts(false);
    for id in 10..16 {
        one_pass(a, &[(id, MB + usize::from(id))]).unwrap();
    }
    // one object over two packs, of which the first is nearly empty afterwards
    one_pass(a, &[(20, PACK_PLAIN - MB), (21, 2 * MB)]).unwrap();
    a.store.marker().unwrap();
    a.store.delete(&name(20)).unwrap();
    a.store.delete(&name(12)).unwrap();
    a.store.flush().unwrap();
    assert_eq!(packs(s), 7);
}

fn packs(s: &MemorySlots) -> usize {
    let used: BTreeSet<u64> = s.disk().data.keys().copied().collect();
    used.iter().filter(|s| **s >= 2).count()
}

#[test]
fn half_empty_packs_are_put_together() {
    let (s, a) = start(128);
    scattered(&s, &a);
    let before = check(&s);
    a.store.set_compacts(true);
    one_pass(&a, &[]).unwrap();
    assert_eq!(check(&s), before);
    assert_eq!(packs(&s), 1, "the old ones are scrubbed");
    let r = record(&s);
    assert!(r.lease.is_none() && r.res.is_empty());
    // nothing left to do: nothing is written
    let count = writes(&s);
    one_pass(&a, &[]).unwrap();
    assert_eq!(writes(&s), count);
}

/// Cut off at any request, and with another device that keeps working in between.
#[test]
fn putting_together_never_loses_anything() {
    let (s, a) = start(128);
    scattered(&s, &a);
    a.store.set_compacts(true);
    s.disk().count = 0;
    one_pass(&a, &[]).unwrap();
    let n = s.disk().count;
    for at in 1..=n {
        for f in [Fault::Before, Fault::After] {
            let (s, a) = start(128);
            scattered(&s, &a);
            let before = check(&s);
            a.store.set_compacts(true);
            s.disk().count = 0;
            s.disk().fault = Some((at, f));
            let _ = one_pass(&a, &[]);
            s.disk().fault = None;
            assert_eq!(check(&s), before, "{at} {f:?}");
            // another device goes on at once, and tidies up once the lease is over
            let b = Device::new(&s, 2);
            one_pass(&b, &[(30, 500)]).unwrap();
            b.store.marker().unwrap();
            b.store.delete(&name(11)).unwrap();
            b.store.flush().unwrap();
            s.pass_time(20 * 60_000);
            one_pass(&b, &[]).unwrap();
            one_pass(&a, &[]).unwrap();
            let mut after = before;
            after.remove(&11);
            after.insert(30, 500);
            assert_eq!(check(&s), after, "{at} {f:?}");
        }
    }
}

/// Runs `then` once, right after the n-th write of a pack.
struct Between<F>(MemorySlots, std::sync::Mutex<(u32, Option<F>)>);

impl<F: FnOnce() + Send> super::packstore::Slots for Between<F> {
    fn now(&self) -> u64 {
        super::packstore::Slots::now(&self.0)
    }
    fn info(&self) -> super::ServerResult<super::client::Info> {
        self.0.info()
    }
    fn entry(&self) -> super::ServerResult<Option<Vec<u8>>> {
        self.0.entry()
    }
    fn stat(&self, from: u64, n: u64) -> super::ServerResult<Vec<[u8; 16]>> {
        self.0.stat(from, n)
    }
    fn read(&self, slot: u64) -> super::ServerResult<(Vec<u8>, [u8; 16])> {
        self.0.read(slot)
    }
    fn write(
        &self,
        slot: u64,
        v: &[u8; 16],
        data: Vec<u8>,
        extra: super::client::HeaderExtra,
    ) -> super::ServerResult<[u8; 16]> {
        let written = self.0.write(slot, v, data, extra);
        if slot >= 2 {
            let mut m = self.1.lock().unwrap();
            m.0 -= 1;
            if m.0 == 0 {
                let then = m.1.take().unwrap();
                drop(m);
                then();
            }
        }
        written
    }
    fn scrub(&self, slot: u64, v: &[u8; 16]) -> super::ServerResult<[u8; 16]> {
        self.0.scrub(slot, v)
    }
    fn grow(&self, slots: u64) -> super::ServerResult<u64> {
        self.0.grow(slots)
    }
    fn report(&self, r: &super::client::Report) -> super::ServerResult<()> {
        self.0.report(r)
    }
    fn close(&self) {}
    fn purge(&self, order: &[u8]) -> super::ServerResult<()> {
        self.0.purge(order)
    }
    fn purge_order(&self) -> super::ServerResult<Option<Vec<u8>>> {
        self.0.purge_order()
    }
}

/// While packs are put together, another device empties one of them and its slot gets a new pack
/// with an object at the same place. The new object must not get the old bytes.
#[test]
fn a_slot_that_is_used_again_meanwhile_is_left_alone() {
    let (s, a) = start(10);
    scattered(&s, &a);
    let b = Device::new(&s, 2);
    b.store.set_compacts(false);
    let meanwhile = move || {
        b.store.marker().unwrap();
        for id in [10, 11, 13] {
            b.store.delete(&name(id)).unwrap();
        }
        b.store.flush().unwrap();
        one_pass(&b, &[(40, MB + 10), (41, MB + 11)]).unwrap();
        one_pass(&b, &[(42, MB + 13)]).unwrap();
    };
    let slots = Between(s.clone(), std::sync::Mutex::new((1, Some(meanwhile))));
    let info = DeviceInfo {
        public_key: [1; 32],
        model: "iPhone".into(),
        name: None,
        app: "1".into(),
    };
    let dir = tempfile::tempdir().unwrap();
    let store = PackStore::new(Arc::new(slots), lk(), [1; 32], info, dir.path());
    store.marker().unwrap();
    store.header().unwrap();
    store.finish().unwrap();
    // `check` compares every byte
    let there: Vec<u8> = check(&s).keys().copied().collect();
    assert_eq!(there, [14, 15, 21, 40, 41, 42]);
    one_pass(&a, &[]).unwrap();
    assert_eq!(check(&s).len(), 6);
}

//! Multi-device tests for Enclave Link against the in-memory remote (sync.md §11).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::journal::{ItemKind, ItemMeta};
use crate::kdf::KdfParams;
use crate::link::engine::{Engine, LinkNotice};
use crate::link::remote::{MemoryRemote, Remote};
use crate::link::state::{Pause, Status};
use crate::store::Store;
use crate::vault::{ObjectRole, UnlockResult, Vault};

pub(super) const PW: &str = "correct horse battery staple";
const HOUR: u64 = 60 * 60 * 1000;

pub(super) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// One keychain key for every simulated device; the MAC binds it to each device id.
const TEST_DEVICE_KEY: [u8; 32] = [0x42; 32];

pub(super) struct Device {
    dir: tempfile::TempDir,
    pub(super) engine: Engine,
    pub(super) vault: Option<Vault>,
}

impl Device {
    fn new(remote: &Arc<MemoryRemote>) -> Self {
        Self::on(remote.clone())
    }

    pub(super) fn on(r: Arc<dyn Remote>) -> Self {
        crate::link::state::set_device_key(TEST_DEVICE_KEY);
        let dir = tempfile::tempdir().unwrap();
        Self {
            engine: Engine::new(dir.path(), r, "iPhone", None),
            dir,
            vault: None,
        }
    }

    pub(super) fn root(&self) -> &Path {
        self.dir.path()
    }

    fn create(remote: &Arc<MemoryRemote>) -> Self {
        Self::new(remote).with_vault()
    }

    pub(super) fn with_vault(mut self) -> Self {
        let (v, _) = Vault::create(self.root(), PW, KdfParams::DEFAULT).unwrap();
        self.vault = Some(v);
        self
    }

    pub(super) fn unlock(&mut self, pw: &str) -> bool {
        self.lock();
        match Vault::unlock(self.root(), pw, 1, 1).unwrap() {
            UnlockResult::Open(v) => {
                self.vault = Some(v);
                true
            }
            _ => false,
        }
    }

    pub(super) fn lock(&mut self) {
        if let Some(v) = self.vault.take() {
            v.lock();
        }
    }

    pub(super) fn v(&self) -> &Vault {
        self.vault.as_ref().expect("vault open")
    }

    fn sync_at(&self, at: u64) -> crate::link::engine::Report {
        self.engine.sync(self.vault.as_ref(), at).unwrap()
    }

    pub(super) fn sync(&self) -> crate::link::engine::Report {
        self.sync_at(now())
    }

    pub(super) fn import(&self, data: &[u8]) -> crate::journal::ItemId {
        let meta = ItemMeta {
            imported: 1,
            ..ItemMeta::default()
        };
        let mut s = self.v().begin_import(ItemKind::Photo, meta).unwrap();
        for (role, bytes) in [
            (ObjectRole::Original, data),
            (ObjectRole::ThumbSmall, &data[..1]),
        ] {
            let mut w = s.add_object(role).unwrap();
            w.write(bytes).unwrap();
            w.finish().unwrap();
        }
        s.commit().unwrap()
    }

    /// Items with their objects, as the open vault folds them.
    pub(super) fn items(&self) -> BTreeMap<[u8; 16], BTreeSet<[u8; 16]>> {
        self.v()
            .items()
            .unwrap()
            .into_iter()
            .map(|it| (it.id.0, it.objects.values().copied().collect()))
            .collect()
    }

    pub(super) fn has_all_objects(&self) -> bool {
        let store = Store::new(self.root());
        self.items()
            .values()
            .flatten()
            .all(|o| store.object_path(o).exists())
    }

    pub(super) fn header(&self) -> Vec<u8> {
        std::fs::read(Store::new(self.root()).header_path()).unwrap()
    }
}

pub(super) const DURESS: &str = "a very different password";

impl Device {
    /// The duress password on the lock screen; the order that waits for delivery afterwards.
    pub(super) fn panic(&mut self) -> Option<Vec<u8>> {
        self.lock();
        match Vault::unlock(self.root(), DURESS, 1, 1).unwrap() {
            UnlockResult::Duress(v) => self.vault = Some(v),
            _ => panic!("expected Duress"),
        }
        assert!(self.items().is_empty());
        crate::link::purge::pending(self.root())
    }

    pub(super) fn assert_destroyed(&self) {
        let store = Store::new(self.root());
        assert!(!store.header_path().exists());
        assert!(!store.local_dir().exists());
        assert!(!self.root().join("objects").exists());
        assert_eq!(self.engine.status(), Status::Off);
    }
}

fn pair() -> (Arc<MemoryRemote>, Device, Device) {
    let remote = Arc::new(MemoryRemote::default());
    let a = Device::create(&remote);
    a.import(b"first photo");
    a.import(b"second photo");
    a.engine.enable(a.v(), false).unwrap();
    assert_eq!(a.sync().status, Status::Active);
    let mut b = Device::new(&remote);
    assert!(b.engine.remote_has_vault().unwrap());
    b.engine.join().unwrap();
    assert_eq!(b.engine.status(), Status::Joining);
    assert!(b.unlock(PW));
    let r = b.sync();
    assert_eq!(r.status, Status::Active);
    (remote, a, b)
}

#[test]
fn join_loads_the_vault_and_changes_flow_both_ways() {
    let (remote, a, b) = pair();
    assert_eq!(b.items(), a.items());
    assert!(b.has_all_objects());
    assert_eq!(b.sync().percent, 100);

    let id = b.import(b"from b");
    b.sync();
    assert!(a.sync().changed);
    assert_eq!(a.items(), b.items());

    // Permanent delete on A reaches B and the remote.
    let objects = a.items()[&id.0].clone();
    a.v().delete_items(&[id]).unwrap();
    a.sync();
    b.sync();
    assert!(!b.items().contains_key(&id.0));
    let store_b = Store::new(b.root());
    for o in &objects {
        assert!(!store_b.object_path(o).exists(), "deleted blob left on B");
        assert!(!remote.object_ids().contains(&crate::store::hex_id(o)));
    }
}

#[test]
fn password_change_reaches_a_locked_device() {
    let (_remote, a, mut b) = pair();
    b.lock();
    a.v()
        .change_password(PW, "new password one", KdfParams::DEFAULT)
        .unwrap();
    a.sync();
    assert_eq!(b.sync().status, Status::Active);
    assert!(!b.unlock(PW));
    assert!(b.unlock("new password one"));
    assert_eq!(b.items(), a.items());
}

#[test]
fn password_reset_with_the_recovery_key_reaches_other_devices() {
    let (_remote, mut a, mut b) = pair();
    let rk = a.v().rotate_recovery(PW).unwrap();
    a.sync();
    b.sync();
    a.lock();
    let (v, new_rk) = Vault::reset_password(a.root(), &rk, "reset password").unwrap();
    a.vault = Some(v);
    a.sync();
    // Open on B: it stays open and is told that the password changed.
    let r = b.sync();
    assert!(r.notices.contains(&LinkNotice::PasswordChangedElsewhere));
    b.lock();
    assert!(!b.unlock(PW));
    assert!(b.unlock("reset password"));
    assert_eq!(b.items(), a.items());
    assert!(Vault::check_recovery(b.root(), &rk).is_err());
    assert!(Vault::check_recovery(b.root(), &new_rk).is_ok());
}

#[test]
fn concurrent_changes_of_one_slot_merge_field_by_field() {
    let (remote, a, b) = pair();
    // Offline at the same time: A changes the password, B sets a duress password.
    remote.set_available(false);
    a.v()
        .change_password(PW, "password of a", KdfParams::DEFAULT)
        .unwrap();
    b.v().set_duress(PW, "duress of b").unwrap();
    assert_eq!(
        a.engine.sync(a.vault.as_ref(), now()).unwrap().status,
        Status::Paused(Pause::Unavailable)
    );
    remote.set_available(true);
    a.sync();
    let rb = b.sync();
    assert!(rb.notices.contains(&LinkNotice::PasswordChangedElsewhere));
    a.sync();
    b.sync();
    assert_eq!(a.header(), b.header(), "both devices converge");
    assert_eq!(remote.header_bytes().unwrap(), a.header());
    // Both changes survived.
    let mut c = Device::new(&remote);
    c.engine.join().unwrap();
    assert!(!c.unlock(PW));
    assert!(c.unlock("password of a"));
    assert!(b.v().is_duress_enabled() || a.v().is_duress_enabled());
}

#[test]
fn locked_conflict_unlocks_through_the_candidate() {
    let (remote, a, mut b) = pair();
    remote.set_available(false);
    a.v()
        .change_password(PW, "password of a", KdfParams::DEFAULT)
        .unwrap();
    b.v().set_duress(PW, "duress of b").unwrap();
    b.lock();
    remote.set_available(true);
    a.sync();
    let r = b.sync();
    assert!(r.conflict, "keyless merge cannot resolve slot 0");
    // The new password from A opens B through the held-back remote header.
    assert!(b.unlock("password of a"));
    b.sync();
    a.sync();
    assert_eq!(a.header(), b.header());
    assert!(!b.sync().conflict);
}

#[test]
fn missing_remote_files_heal_and_deletions_do_not() {
    let (remote, a, b) = pair();
    // A holds every object, also B's first segment, so the dropped one is A's to heal.
    a.sync();
    let ids = remote.object_ids();
    remote.fault_drop(&ids[0]);
    let t = now();
    a.sync_at(t);
    assert!(
        !remote.object_ids().contains(&ids[0]),
        "no heal before an hour"
    );
    a.sync_at(t + HOUR + 1);
    assert!(
        remote.object_ids().contains(&ids[0]),
        "healed by the owning vault"
    );
    b.sync();
    assert_eq!(a.items(), b.items());
}

#[test]
fn empty_remote_pauses_until_uploaded_again() {
    let (remote, a, b) = pair();
    remote.clear().unwrap();
    assert_eq!(a.sync().status, Status::Paused(Pause::DataMissing));
    assert_eq!(b.sync().status, Status::Paused(Pause::DataMissing));
    assert!(
        a.has_all_objects() && b.has_all_objects(),
        "nothing local is lost"
    );
    a.engine.upload_again().unwrap();
    assert_eq!(a.sync().status, Status::Active);
    b.engine.upload_again().unwrap();
    assert_eq!(b.sync().status, Status::Active);
    assert_eq!(a.items(), b.items());
    assert!(remote.header_bytes().is_some());
}

#[test]
fn replayed_header_is_undone_by_the_owner() {
    let (remote, a, mut b) = pair();
    let old = remote.header_bytes().unwrap();
    a.v()
        .change_password(PW, "newer password", KdfParams::DEFAULT)
        .unwrap();
    a.sync();
    b.sync();
    let current = a.header();
    // The remote plays back the old header.
    remote.fault_set_header(old.clone());
    a.sync();
    assert_eq!(
        remote.header_bytes().unwrap(),
        current,
        "the owner rejects the replay"
    );
    // A locked device does not take the replay, and the old password does not open it.
    remote.fault_set_header(old);
    b.lock();
    b.sync();
    assert_eq!(
        b.header(),
        current,
        "a locked device writes no unit it cannot check"
    );
    assert!(!b.unlock(PW));
    assert!(b.unlock("newer password"));
    b.sync();
    assert_eq!(b.header(), current);
}

#[test]
fn inner_enclave_syncs_whole_pool_and_cleans_up_after_deletion() {
    let (_remote, a, mut b) = pair();
    let (slot, _) = a.v().create_inner(PW, "inner password").unwrap();
    assert_eq!(slot, 1);
    a.sync();
    b.sync();
    // B opens the Inner Enclave it never saw before (trust on first use).
    assert!(b.unlock("inner password"));
    assert!(!b.v().is_read_only());
    let secret = b.import(b"inner photo");
    b.sync();
    b.lock();
    assert!(b.unlock(PW));
    b.sync();
    a.sync();
    let pool_a = Store::new(a.root()).list_objects().unwrap().len();
    let pool_b = Store::new(b.root()).list_objects().unwrap().len();
    assert_eq!(
        pool_a, pool_b,
        "the whole pool syncs, whichever vault is open"
    );
    assert!(!a.items().contains_key(&secret.0));

    // The Inner Enclave deletes itself on B; A's main vault removes the leftovers.
    b.lock();
    assert!(b.unlock("inner password"));
    b.v().erase("inner password").unwrap();
    b.vault = None;
    b.sync();
    let t = now();
    a.sync_at(t);
    a.sync_at(t + 2 * 24 * HOUR);
    let view = a.v().link_view().unwrap();
    assert!(view.main_all_free);
    assert!(view
        .foreign
        .iter()
        .all(|x| !Store::new(a.root()).object_path(x).exists()));
    assert!(b.unlock(PW));
    b.sync();
    assert_eq!(a.items(), b.items());
}

#[test]
fn turning_off_everywhere_reaches_other_devices() {
    let (remote, a, mut b) = pair();
    b.lock();
    a.engine.disable(a.vault.as_ref(), true, now()).unwrap();
    assert_eq!(a.engine.status(), Status::Off);
    assert!(remote.object_ids().is_empty());
    assert_eq!(b.sync().status, Status::Paused(Pause::EndedElsewhere));
    assert!(b.unlock(PW));
    let r = b.sync();
    assert_eq!(r.status, Status::Off);
    assert!(r.notices.contains(&LinkNotice::EndedElsewhere));
    assert_eq!(b.items(), a.items(), "nothing local is deleted");
}

#[test]
fn turning_off_everywhere_skips_names_that_are_no_object_id() {
    let (remote, a, _b) = pair();
    remote.fault_put_object("ZZ-not-an-object-id", b"junk".to_vec());
    a.engine.disable(a.vault.as_ref(), true, now()).unwrap();
    assert_eq!(a.engine.status(), Status::Off);
    assert_eq!(remote.object_ids(), vec!["ZZ-not-an-object-id".to_owned()]);
    assert!(remote.header_bytes().is_none());
}

#[test]
fn local_only_count_names_changes_that_are_not_in_the_remote() {
    let (remote, _a, b) = pair();
    // The pass that joined wrote B's first segment after its upload step; the next one sends it.
    b.sync();
    assert_eq!(b.engine.local_only_count().unwrap(), 0);
    remote.set_available(false);
    b.import(b"only here");
    assert!(
        b.engine.local_only_count().is_err(),
        "unreachable remote is no answer"
    );
    remote.set_available(true);
    assert!(b.engine.local_only_count().unwrap() > 0);
    b.sync();
    assert_eq!(b.engine.local_only_count().unwrap(), 0);
}

#[test]
fn account_change_and_foreign_vault_pause() {
    let (remote, a, _b) = pair();
    remote.set_account(b"someone else".to_vec());
    assert_eq!(a.sync().status, Status::Paused(Pause::AccountChanged));
    remote.set_account(b"account".to_vec());
    assert_eq!(a.sync().status, Status::Active);

    let other = Arc::new(MemoryRemote::default());
    let x = Device::create(&other);
    x.engine.enable(x.v(), false).unwrap();
    x.sync();
    let y = Device::create(&other);
    assert_eq!(
        y.engine.enable(y.v(), false),
        Err(crate::error::Error::RemoteOccupied)
    );
    assert_eq!(x.sync().status, Status::Active);
    y.engine.enable(y.v(), true).unwrap();
    y.sync();
    assert_eq!(x.sync().status, Status::Paused(Pause::Replaced));
}

#[test]
fn garbage_objects_are_rejected() {
    let (remote, a, _b) = pair();
    remote.fault_put_object(&"ab".repeat(16), b"ZENO not really an object".to_vec());
    a.sync();
    assert!(!Store::new(a.root()).object_path(&[0xab; 16]).exists());
}

/// Small deterministic generator for the simulation.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn simulation_converges_under_a_faulty_remote() {
    for seed in [0x5eed_u64, 0xc0ffee, 0xbad5eed] {
        let mut rng = Rng(seed);
        let (remote, a, b) = pair();
        let mut c = Device::new(&remote);
        c.engine.join().unwrap();
        assert!(c.unlock(PW));
        c.sync();
        let devices = [&a, &b, &c];
        let mut t = now();
        for step in 0..60 {
            let d = devices[rng.below(3) as usize];
            match rng.below(10) {
                0..=3 => {
                    d.import(format!("photo {seed} {step}").as_bytes());
                }
                4 => {
                    let items: Vec<_> = d.v().items().unwrap().into_iter().map(|i| i.id).collect();
                    if !items.is_empty() {
                        let pick = items[rng.below(items.len() as u64) as usize];
                        d.v().delete_items(&[pick]).unwrap();
                    }
                }
                5 => {
                    let items: Vec<_> = d.v().items().unwrap().into_iter().map(|i| i.id).collect();
                    if !items.is_empty() {
                        let pick = items[rng.below(items.len() as u64) as usize];
                        d.v().trash_items(&[pick], t).unwrap();
                    }
                }
                6 => {
                    // The remote loses a random file.
                    let ids = remote.object_ids();
                    if !ids.is_empty() {
                        remote.fault_drop(&ids[rng.below(ids.len() as u64) as usize]);
                    }
                }
                7 => remote.set_available(rng.below(2) == 0),
                _ => {}
            }
            t += rng.below(HOUR / 2);
            let _ = d.engine.sync(d.vault.as_ref(), t);
        }
        remote.set_available(true);
        for _ in 0..6 {
            t += 2 * HOUR;
            for d in devices {
                d.sync_at(t);
            }
        }
        assert_eq!(a.items(), b.items(), "seed {seed:x}");
        assert_eq!(a.items(), c.items(), "seed {seed:x}");
        for d in devices {
            assert!(d.has_all_objects(), "seed {seed:x}");
            assert_eq!(d.sync_at(t).percent, 100, "seed {seed:x}");
        }
    }
}

#[test]
fn adopt_moves_contents_and_resumes_without_duplicates() {
    let remote = Arc::new(MemoryRemote::default());
    let src = Device::create(&remote);
    let kept = src.import(b"kept photo");
    let trashed = src.import(b"trashed photo");
    src.v().trash_items(&[trashed], 5).unwrap();
    let album = src.v().create_album("Private").unwrap();
    src.v().add_to_album(album, &[kept]).unwrap();
    src.v().set_album_pin(album, Some("1234")).unwrap();
    let dst = Device::create(&Arc::new(MemoryRemote::default()));
    dst.import(b"already there");

    let mut seen = Vec::new();
    src.v()
        .link_adopt_into(dst.v(), |d, t| seen.push((d, t)))
        .unwrap();
    assert_eq!(seen.last(), Some(&(2, 2)));
    // A second run (as after a crash) adds nothing.
    src.v().link_adopt_into(dst.v(), |_, _| {}).unwrap();
    let items = dst.v().items().unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(
        items.iter().filter(|i| i.meta.trashed == Some(5)).count(),
        1
    );
    let albums = dst.v().albums().unwrap();
    assert_eq!(albums.len(), 1);
    assert_eq!(albums[0].id, album);
    assert!(albums[0].locked);
    assert!(
        dst.v().verify_album_pin(album, "1234").unwrap(),
        "lock code still valid"
    );
    assert_eq!(dst.v().album_items(album).unwrap().len(), 1);
    // New object ids, readable content.
    let moved = items
        .iter()
        .find(|i| i.albums.contains(&album))
        .expect("member");
    assert!(moved
        .objects
        .values()
        .all(|o| !src.items()[&kept.0].contains(o)));
    let orig = moved.objects[&ObjectRole::Original];
    assert_eq!(
        dst.v().open_object(orig).unwrap().read_all().unwrap(),
        b"kept photo"
    );
}

#[test]
fn reconnect_takes_the_shared_header_and_merges_objects() {
    let (remote, a, b) = pair();
    b.engine.disable(None, false, now()).unwrap();
    assert_eq!(b.engine.status(), Status::Off);
    assert!(b.engine.remote_matches_local().unwrap());
    assert!(!Device::create(&remote)
        .engine
        .remote_matches_local()
        .unwrap());
    a.v()
        .change_password(PW, "changed while b was off", KdfParams::DEFAULT)
        .unwrap();
    a.sync();
    let only_b = b.import(b"made while off");
    b.engine.enable(b.v(), false).unwrap();
    let r = b.sync();
    assert!(r.notices.contains(&LinkNotice::PasswordChangedElsewhere));
    a.sync();
    assert_eq!(
        a.header(),
        b.header(),
        "the shared header wins without a base"
    );
    assert!(
        a.items().contains_key(&only_b.0),
        "objects are merged as a union"
    );
    assert_eq!(a.items(), b.items());
}

#[test]
fn progress_is_reported_and_fetch_loads_one_object() {
    let remote = Arc::new(MemoryRemote::default());
    let a = Device::create(&remote);
    for i in 0..5 {
        a.import(format!("photo number {i}").as_bytes());
    }
    a.engine.enable(a.v(), false).unwrap();
    let seen = std::sync::Mutex::new(Vec::new());
    a.engine
        .sync_with_progress(a.vault.as_ref(), now(), &|p| seen.lock().unwrap().push(p))
        .unwrap();
    let seen = seen.into_inner().unwrap();
    assert_eq!(seen.last(), Some(&100));
    assert!(seen.windows(2).all(|w| w[0] <= w[1]), "monotonic: {seen:?}");

    let b = Device::new(&remote);
    b.engine.join().unwrap();
    let id = remote.object_ids()[0].clone();
    assert!(b.engine.fetch(&id).unwrap());
    assert!(Store::new(b.root())
        .object_path(&crate::store::parse_id(&id).unwrap())
        .exists());
    assert!(
        !b.engine.fetch(&"00".repeat(16)).unwrap(),
        "not in the remote"
    );
}

/// Turning Link off and on again is the same device: no new entry in the device list.
#[test]
fn turning_link_off_and_on_keeps_one_device_entry() {
    for everywhere in [false, true] {
        let remote = Arc::new(MemoryRemote::default());
        let mut a = Device::create(&remote);
        a.import(b"photo");
        for round in 0..5u64 {
            let at = now() + round * 25 * HOUR;
            a.engine.enable(a.v(), false).unwrap();
            assert_eq!(a.sync_at(at).status, Status::Active);
            a.import(format!("round {round}").as_bytes());
            a.sync_at(at);
            assert!(a.unlock(PW));
            a.sync_at(at + HOUR);
            a.engine
                .disable(a.vault.as_ref(), everywhere, at + HOUR)
                .unwrap();
            let devices = a.v().link_devices().unwrap();
            assert_eq!(devices.len(), 1, "everywhere {everywhere}, round {round}");
        }
    }
}

#[test]
fn the_duress_password_destroys_the_vault_everywhere() {
    let (remote, mut a, mut b) = pair();
    a.v().set_duress(PW, DURESS).unwrap();
    a.sync();
    b.sync();
    b.lock();
    // entered on the other device: the order has travelled with the vault
    let before = a.header();
    b.unlock(PW);
    let order = b.panic().expect("an order");
    assert_eq!(b.engine.status(), Status::Off);
    remote.purge(&order).unwrap();
    crate::link::purge::delivered(b.root()).unwrap();
    assert_eq!(crate::link::purge::pending(b.root()), None);
    assert_eq!(remote.header_bytes(), None);
    assert!(remote.object_ids().is_empty());
    // repeating it changes nothing
    remote.purge(&order).unwrap();

    // the first device is locked when it hears of it
    assert_eq!(a.header(), before);
    a.lock();
    let r = a.sync();
    assert_eq!(
        (r.status, r.notices),
        (Status::Off, vec![LinkNotice::Purged])
    );
    a.assert_destroyed();
    // the storage is free for a new vault, and an old order does not touch it
    let c = Device::create(&remote);
    c.engine.enable(c.v(), false).unwrap();
    assert_eq!(c.sync().status, Status::Active);
    remote.purge(&order).unwrap();
    assert_eq!(remote.header_bytes(), Some(c.header()));
    assert_eq!(c.sync().status, Status::Active);
}

#[test]
fn an_open_vault_is_locked_and_destroyed_too() {
    let (remote, mut a, b) = pair();
    a.v().set_duress(PW, DURESS).unwrap();
    a.sync();
    // B has not heard of the duress password, only of the key that checks the order
    let order = a.panic().unwrap();
    remote.purge(&order).unwrap();
    assert_eq!(b.sync().notices, [LinkNotice::Purged]);
    assert_eq!(b.v().items().err(), Some(crate::Error::Locked));
    b.assert_destroyed();
}

#[test]
fn the_order_counts_even_if_the_files_were_gone_first() {
    let (remote, mut a, mut b) = pair();
    a.v().set_duress(PW, DURESS).unwrap();
    a.sync();
    b.sync();
    b.lock();
    let order = a.panic().unwrap();
    for id in remote.object_ids() {
        remote.fault_drop(&id);
    }
    remote.delete_header().unwrap();
    assert_eq!(b.sync().status, Status::Paused(Pause::DataMissing));
    remote.put_marker(&order).unwrap();
    assert_eq!(b.sync().notices, [LinkNotice::Purged]);
    b.assert_destroyed();
}

#[test]
fn the_storage_cannot_order_a_purge_itself() {
    let (remote, _a, mut b) = pair();
    let (_other, mut x, _y) = pair();
    x.v().set_duress(PW, DURESS).unwrap();
    let mut foreign = x.panic().unwrap();
    for locked in [false, true] {
        if locked {
            b.lock();
        }
        remote.put_marker(&foreign).unwrap();
        assert!(b.sync().notices.is_empty());
        // with the right vault id, but no signature of the vault
        foreign[6..22].copy_from_slice(&b.header()[8..24]);
        remote.put_marker(&foreign).unwrap();
        assert!(b.sync().notices.is_empty());
    }
    assert!(b.unlock(PW));
    assert!(b.has_all_objects());
}

#[test]
fn a_duress_password_without_an_order_stays_on_the_device() {
    // Link is off
    let remote = Arc::new(MemoryRemote::default());
    let mut a = Device::create(&remote);
    a.v().set_duress(PW, DURESS).unwrap();
    assert_eq!(a.panic(), None);

    // disabled and set on a version without orders
    let (_remote, mut a, _b) = pair();
    a.v().set_duress(PW, DURESS).unwrap();
    let store = Store::new(a.root());
    let sealed = crate::link::purge::read_sealed(&store).unwrap();
    let (vk, id) = (crate::keys::VaultKey::from_bytes([1; 32]), [2; 16]);
    crate::link::purge::store_sealed(&store, None, &vk, &id).unwrap();
    let filler = crate::link::purge::read_sealed(&store).unwrap();
    assert_eq!(sealed.len(), filler.len());
    assert_eq!(a.panic(), None);

    // turned off again: the file holds nothing any more
    let (_remote, a, b) = pair();
    a.v().set_duress(PW, DURESS).unwrap();
    a.sync();
    b.sync();
    let sealed = |d: &Device| crate::link::purge::read_sealed(&Store::new(d.root())).unwrap();
    assert_eq!(sealed(&a), sealed(&b));
    let old = sealed(&a);
    a.v().disable_duress(PW).unwrap();
    a.sync();
    b.sync();
    assert_ne!(sealed(&a), old);
    assert_ne!(sealed(&b), old);
}

#[test]
fn the_storage_can_be_switched() {
    let (old, a, b) = pair();
    let new = Arc::new(MemoryRemote::new(b"another account".to_vec()));
    let at_new = |d: &Device| Engine::new(d.root(), new.clone(), "iPhone", None);
    let moved = at_new(&a);
    assert!(a.engine.is_for_this_remote() && !moved.is_for_this_remote());
    // what is in use cannot be removed by mistake
    let refused = a.engine.remove_remote(a.v(), now());
    assert_eq!(refused.err(), Some(crate::Error::InvalidInput));

    // a new storage that cannot be reached: nothing has changed
    new.set_available(false);
    assert!(moved.enable(a.v(), false).is_err());
    assert!(a.engine.is_for_this_remote());
    assert_eq!(a.sync().status, Status::Active);

    new.set_available(true);
    moved.enable(a.v(), false).unwrap();
    assert!(moved.is_for_this_remote());
    let r = moved.sync(a.vault.as_ref(), now()).unwrap();
    assert_eq!((r.status, r.percent), (Status::Active, 100));
    assert_eq!(new.object_ids(), old.object_ids());

    // the old storage goes; the other device is told and follows
    a.engine.remove_remote(a.v(), now()).unwrap();
    a.engine.remove_remote(a.v(), now()).unwrap();
    assert!(old.object_ids().is_empty() && old.header_bytes().is_none());
    assert_eq!(b.sync().notices, [LinkNotice::EndedElsewhere]);
    let id = b.import(b"while off");
    let b_new = at_new(&b);
    b_new.enable(b.v(), false).unwrap();
    b_new.sync(b.vault.as_ref(), now()).unwrap();
    moved.sync(a.vault.as_ref(), now()).unwrap();
    assert!(a.items().contains_key(&id.0));
    assert_eq!(a.items(), b.items());

    // another vault there stays
    let c = Device::create(&old);
    c.engine.enable(c.v(), false).unwrap();
    c.sync();
    let refused = a.engine.remove_remote(a.v(), now());
    assert_eq!(refused.err(), Some(crate::Error::RemoteOccupied));
    assert_eq!(c.sync().status, Status::Active);
}

fn note_texts(d: &Device) -> Vec<String> {
    let mut out: Vec<String> = d
        .v()
        .items()
        .unwrap()
        .iter()
        .filter(|it| it.meta.mime.as_deref() == Some(crate::journal::NOTE_MIME))
        .map(|it| {
            let o = it.objects[&ObjectRole::Original];
            String::from_utf8(d.v().open_object(o).unwrap().read_all().unwrap()).unwrap()
        })
        .collect();
    out.sort();
    out
}

#[test]
fn a_note_edited_on_two_devices_keeps_both_versions() {
    let (remote, a, b) = pair();
    let folder = a.v().create_folder("Ideas", None).unwrap();
    let id = a.v().save_note(None, &[folder], "start", 1).unwrap();
    a.sync();
    b.sync();
    assert_eq!(note_texts(&b), ["start"]);

    // Both edit the same version before either syncs; A even twice.
    let a1 = a.v().save_note(id, &[folder], "from A", 2).unwrap();
    a.v().save_note(a1, &[folder], "from A, twice", 3).unwrap();
    b.v().save_note(id, &[folder], "from B", 4).unwrap();
    for _ in 0..2 {
        a.sync();
        b.sync();
    }
    for d in [&a, &b] {
        assert_eq!(note_texts(d), ["from A, twice", "from B"]);
        assert!(d.has_all_objects());
        let items = d.v().items().unwrap();
        let notes = items.iter().filter(|i| i.kind == ItemKind::Document);
        assert!(notes.clone().count() == 2 && notes.clone().all(|n| n.albums == vec![folder]));
    }
    // Nothing of the replaced versions is left in the storage.
    let view = a.v().link_view().unwrap();
    assert!(view.orphan.is_empty());
    for x in &view.gone {
        assert!(!remote.object_ids().contains(&crate::store::hex_id(x)));
    }
}

#[test]
fn a_sync_under_an_open_editor_loses_nothing() {
    let (_remote, a, b) = pair();
    let id = a.v().save_note(None, &[], "start", 1).unwrap();
    a.sync();
    b.sync();
    // B has the note open while the new version of A arrives and the old one goes.
    a.v().save_note(id, &[], "from A", 2).unwrap();
    a.sync();
    b.sync();
    assert_eq!(note_texts(&b), ["from A"]);
    b.v().save_note(id, &[], "from B", 3).unwrap();
    b.sync();
    a.sync();
    assert_eq!(note_texts(&a), ["from A", "from B"]);

    // Trashed here, edited there: the edit stays.
    let c = a.v().save_note(None, &[], "third", 4).unwrap();
    a.sync();
    b.sync();
    a.v().trash_items(&[c.unwrap()], 5).unwrap();
    b.v().save_note(c, &[], "third, edited", 6).unwrap();
    b.sync();
    a.sync();
    let items = a.v().items().unwrap();
    assert!(items.iter().all(|i| i.meta.trashed.is_none()));
    assert_eq!(note_texts(&a), ["from A", "from B", "third, edited"]);
}

#[test]
fn a_full_device_is_not_a_full_storage() {
    let (remote, a, b) = pair();
    let big = a.import(&vec![7; 300_000]);
    a.sync();
    remote.set_room(Some(100_000));
    let r = b.sync();
    assert_eq!(r.status, Status::Paused(Pause::DeviceFull));
    assert!(r.changed, "what fits has arrived");
    assert!(b.items().contains_key(&big.0) && !b.has_all_objects());
    let staging = crate::link::state::staging(&Store::new(b.root()));
    assert_eq!(std::fs::read_dir(staging).unwrap().count(), 0);
    assert_eq!(b.engine.status(), Status::Paused(Pause::DeviceFull));

    // Changes of this device still go out, and the pause ends by itself.
    let small = b.import(b"from b");
    assert_eq!(b.sync().status, Status::Paused(Pause::DeviceFull));
    a.sync();
    assert!(a.items().contains_key(&small.0));
    remote.set_room(None);
    assert_eq!(b.sync().status, Status::Active);
    assert!(b.has_all_objects());
}

#[test]
fn deleting_elsewhere_helps_a_full_device() {
    let (remote, a, b) = pair();
    let old = a.import(b"to be deleted");
    a.sync();
    b.sync();
    let big = a.import(&vec![7; 300_000]);
    a.v().delete_items(&[old]).unwrap();
    a.sync();
    remote.set_room(Some(100_000));
    let gone = b.items()[&old.0].clone();
    assert_eq!(b.sync().status, Status::Paused(Pause::DeviceFull));
    let store = Store::new(b.root());
    assert!(gone.iter().all(|o| !store.object_path(o).exists()));
    a.v().delete_items(&[big]).unwrap();
    a.sync();
    assert_eq!(b.sync().status, Status::Active);
    assert_eq!(a.items(), b.items());
}

#[test]
fn a_storage_that_reports_later_that_it_is_full_pauses_and_recovers() {
    let (remote, a, b) = pair();
    remote.set_late_quota(Some(200_000));
    let big = a.import(&vec![7; 300_000]);
    assert_eq!(a.sync().status, Status::Paused(Pause::QuotaExceeded));
    // Still known in the next pass, and nothing is uploaded twice or given up.
    assert_eq!(a.sync().status, Status::Paused(Pause::QuotaExceeded));
    assert!(a.has_all_objects());
    // Deleting goes through although the storage is full, and ends the pause.
    a.v().delete_items(&[big]).unwrap();
    assert_eq!(a.sync().status, Status::Active);
    b.sync();
    assert_eq!(a.items(), b.items());
}

// --- Security review 2026-12-21 (audit S1, S2): what a storage without any key can do ---------

/// Audit S1: the storage overwrites slot 0 of the header. Before the fix every device took it
/// over and neither password nor recovery key opened the vault again.
#[test]
fn a_storage_without_a_key_cannot_take_the_main_slot() {
    let (remote, mut a, mut b) = pair();
    let good = remote.header_bytes().unwrap();
    let mut h = good.clone();
    h[51..51 + 152].fill(0xAA);
    remote.fault_set_header(h);

    // B is locked and syncs: it keeps its slot and holds the remote one back.
    b.lock();
    let before = b.header();
    b.sync();
    assert_eq!(b.header(), before, "the locked device keeps its header");
    assert!(b.unlock(PW));
    b.lock();

    // A has the vault open: it keeps its slot, stays open and repairs the storage.
    assert!(a.v().items().is_ok());
    let r = a.sync();
    assert!(r.notices.is_empty(), "{:?}", r.notices);
    assert!(a.v().items().is_ok(), "the open vault stays open");
    assert_eq!(a.header(), good);
    assert_eq!(
        remote.header_bytes().unwrap(),
        good,
        "the good header goes up again"
    );
    a.lock();
    assert!(a.unlock(PW));

    // B takes the repaired header without anything left over.
    b.sync();
    assert!(b.unlock(PW));
    assert_eq!(b.header(), good);
}

/// A password change on another device still reaches a locked one, and the old password stops
/// opening it as soon as the change is known there, though the header stays until a key adopts it.
#[test]
fn a_password_changed_elsewhere_reaches_a_locked_device() {
    let (_remote, a, mut b) = pair();
    b.lock();
    a.v()
        .change_password(PW, "password of a", KdfParams::DEFAULT)
        .unwrap();
    a.sync();
    let before = b.header();
    b.sync();
    assert_eq!(b.header(), before, "slot 0 is held back, not written");
    assert!(!b.unlock(PW), "the old password is known to be replaced");
    assert!(b.unlock("password of a"));
    b.sync();
    assert_eq!(b.header(), a.header(), "the open vault adopted it");
    b.lock();
    assert!(!b.unlock(PW));
    assert!(b.unlock("password of a"));
}

/// Audit S2: the storage damages the body of one journal segment before another device has
/// fetched it. Before the fix that device could not open its vault any more.
#[test]
fn a_damaged_segment_from_the_storage_does_not_lock_a_device_out() {
    let (remote, a, mut b) = pair();
    let known: BTreeSet<String> = remote.object_ids().into_iter().collect();
    a.import(b"third photo");
    assert_eq!(a.sync().status, Status::Active);
    let tmp = tempfile::tempdir().unwrap();
    let mut damaged = Vec::new();
    for id in remote.object_ids() {
        if known.contains(&id) {
            continue;
        }
        let p = tmp.path().join(&id);
        remote.download(&id, &p).unwrap();
        let mut bytes = std::fs::read(&p).unwrap();
        if bytes[6] == 2 {
            bytes[111 + 3] ^= 1;
            remote.fault_put_object(&id, bytes);
            damaged.push(id);
        }
    }
    assert!(!damaged.is_empty(), "a new segment was uploaded");

    b.lock();
    let _ = b.engine.sync(None, now());
    assert!(b.unlock(PW), "the damaged segment is left out");
    let _ = b.sync();
    b.lock();
    assert!(b.unlock(PW), "also after another pass");

    // Once the storage has the right bytes again, B fetches them and is complete.
    a.sync();
    for id in &damaged {
        let good = std::fs::read(a.root().join("objects").join(id)).ok();
        if let Some(good) = good {
            remote.fault_put_object(id, good);
        }
    }
    b.sync();
    b.sync();
    assert!(b.has_all_objects());
}

/// Security review 2026-12-21, P1: `purge.zes` stays the same from one unlock to the next
/// whether a duress password is set or not, so two copies do not tell.
#[test]
fn the_purge_file_says_nothing() {
    let (_remote, mut a, _b) = pair();
    let store = Store::new(a.root());
    let file = || crate::link::purge::read_sealed(&store).unwrap();
    let reopen = |a: &mut Device| {
        a.lock();
        assert!(a.unlock(PW));
    };
    reopen(&mut a);
    let without = file();
    reopen(&mut a);
    assert_eq!(
        file(),
        without,
        "no duress password: same bytes at every unlock"
    );
    a.v().set_duress(PW, DURESS).unwrap();
    reopen(&mut a);
    let with = file();
    reopen(&mut a);
    assert_eq!(file(), with);
    assert_eq!(with.len(), without.len());
    assert_ne!(with, without);
}

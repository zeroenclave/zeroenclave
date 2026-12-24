//! Whole vaults on several devices over the server (sync.md §12): the engine on PackStore, once
//! with slots in memory and once through tunnel and requests.

use std::sync::Arc;

use super::client::{Admission, Client};
use super::entry::{open_with_password, open_with_recovery};
use super::fake::FakeServer;
use super::fake_slots::{Fault, MemorySlots};
use super::keys::LinkKey;
use super::packstore::{DeviceInfo, PackStore, Slots};
use super::zelt::keys::DeviceSecret;
use super::{ENTRY_LEN, HEADER_LEN};
use crate::kdf::KdfParams;
use crate::link::engine::LinkNotice;
use crate::link::remote::Remote;
use crate::link::state::{Pause, Status};
use crate::link::tests::{Device, DURESS, PW};
use crate::store::Store;
use crate::Error;

const SERVER: [u8; 32] = [1; 32];

fn store(slots: Arc<dyn Slots>, n: u8) -> PackStore {
    let device = DeviceInfo {
        public_key: [n; 32],
        model: "iPhone".into(),
        name: None,
        app: "1".into(),
    };
    let dir = std::env::temp_dir().join(format!("ze-parts-{}", rand_name()));
    PackStore::new(slots, LinkKey::restore([7; 32]), SERVER, device, dir)
}

fn rand_name() -> String {
    hex::encode(crate::rng::array::<8>(&mut crate::rng::OsRandom).unwrap())
}

fn first(slots: &MemorySlots) -> Device {
    let s = Arc::new(store(Arc::new(slots.clone()), 1));
    let d = Device::on(s.clone()).with_vault();
    let sealed = [9; ENTRY_LEN - HEADER_LEN];
    s.set_entry(&[&d.header()[..], &sealed].concat());
    d
}

fn other(slots: &MemorySlots, n: u8) -> Device {
    Device::on(Arc::new(store(Arc::new(slots.clone()), n)))
}

fn pair() -> (MemorySlots, Device, Device) {
    pair_on(MemorySlots::new(128))
}

fn pair_on(s: MemorySlots) -> (MemorySlots, Device, Device) {
    let a = first(&s);
    a.import(b"first photo");
    a.import(&vec![3; 9 << 20]);
    a.engine.enable(a.v(), false).unwrap();
    let r = a.sync();
    assert_eq!((r.status, r.percent), (Status::Active, 100));
    let mut b = other(&s, 2);
    assert!(b.engine.remote_has_vault().unwrap());
    b.engine.join().unwrap();
    assert!(b.unlock(PW));
    assert_eq!(b.sync().status, Status::Active);
    (s, a, b)
}

#[test]
fn a_vault_travels_to_another_device_and_back() {
    let (s, a, b) = pair();
    assert_eq!(b.items(), a.items());
    assert!(b.has_all_objects());

    let id = b.import(b"from b");
    b.sync();
    assert!(a.sync().changed);
    assert_eq!(a.items(), b.items());
    assert!(a.has_all_objects());

    a.v().delete_items(&[id]).unwrap();
    a.sync();
    b.sync();
    assert_eq!(a.items(), b.items());
    assert!(!b.items().contains_key(&id.0));

    // nothing changed: no slot is written
    b.sync();
    let before = s.disk().versions.clone();
    a.sync();
    b.sync();
    assert_eq!(s.disk().versions, before);
}

#[test]
fn a_new_password_reaches_the_other_device_and_the_entry_block() {
    let (s, a, mut b) = pair();
    b.lock();
    a.v()
        .change_password(PW, "new password one", KdfParams::DEFAULT)
        .unwrap();
    a.sync();
    let entry = s.disk().entry.clone().unwrap();
    assert_eq!(entry[..HEADER_LEN], a.header());
    assert_eq!(entry[HEADER_LEN..], [9; ENTRY_LEN - HEADER_LEN]);
    b.sync();
    assert!(!b.unlock(PW));
    assert!(b.unlock("new password one"));
    // and the other way round, from a device that never sealed the link key itself
    b.v()
        .change_password("new password one", "new password two", KdfParams::DEFAULT)
        .unwrap();
    b.sync();
    assert_eq!(s.disk().entry.as_ref().unwrap()[..HEADER_LEN], b.header());
    let r = a.sync();
    assert!(r.notices.contains(&LinkNotice::PasswordChangedElsewhere));
}

#[test]
fn turning_off_everywhere_empties_the_server() {
    let (s, a, b) = pair();
    a.engine
        .disable(a.vault.as_ref(), true, crate::link::tests::now())
        .unwrap();
    assert_eq!(s.disk().entry, None);
    assert_eq!(s.disk().data.len(), 2, "only the header slots are left");
    let r = b.sync();
    assert_eq!(r.notices, [LinkNotice::EndedElsewhere]);
    assert!(b.has_all_objects(), "the vault stays on the device");
}

#[test]
fn a_full_server_stops_uploads_only() {
    let small = MemorySlots::new(12);
    small.disk().limit = 12;
    let (_, a, b) = pair_on(small);
    let fill = a.import(&vec![1; 20 << 20]);
    assert_eq!(a.sync().status, Status::Active);
    let too_big = a.import(&vec![2; 80 << 20]);
    let r = a.sync();
    assert_eq!(r.status, Status::Paused(Pause::QuotaExceeded));
    b.sync();
    assert!(b.items().contains_key(&fill.0), "what fits has arrived");
    assert!(b.has_all_objects(), "no photo without its file");
    // deleting helps
    a.v().delete_items(&[too_big]).unwrap();
    assert_eq!(a.sync().status, Status::Active);
    b.sync();
    assert_eq!(a.items(), b.items());
}

#[test]
fn lost_data_is_uploaded_again() {
    let (s, a, b) = pair();
    for slot in 0..2 {
        s.disk().data.remove(&slot);
        s.disk().versions[slot as usize] += 1;
    }
    assert_eq!(a.sync().status, Status::Paused(Pause::DataMissing));
    assert!(a.has_all_objects());
    a.engine.upload_again().unwrap();
    assert_eq!(a.sync().status, Status::Active);
    b.engine.upload_again().unwrap();
    assert_eq!(b.sync().status, Status::Active);
    let mut c = other(&s, 3);
    c.engine.join().unwrap();
    assert!(c.unlock(PW));
    c.sync();
    assert_eq!(c.items(), a.items());
    assert!(c.has_all_objects());
}

/// Two devices that import, delete and sync at random while one request in eight fails.
#[test]
fn devices_agree_after_a_bad_connection() {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = move |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n
    };
    let (s, a, b) = pair();
    for round in 0..40u64 {
        let d = if random(2) == 0 { &a } else { &b };
        match random(4) {
            0 => {
                let items: Vec<_> = d.v().items().unwrap().iter().map(|i| i.id).collect();
                if items.len() > 2 {
                    let one = items[random(items.len() as u64) as usize];
                    d.v().delete_items(&[one]).unwrap();
                }
            }
            1 => drop(d.import(&vec![round as u8; 1 + random(3 << 20) as usize])),
            _ => drop(d.import(format!("photo {round}").as_bytes())),
        }
        for d in [&a, &b] {
            let fault = match random(3) {
                0 => Fault::Before,
                _ => Fault::After,
            };
            let at = s.disk().count + 1 + random(24);
            s.disk().fault = Some((at, fault));
            // pauses and errors are normal here
            let _ = d.engine.sync(d.vault.as_ref(), crate::link::tests::now());
            s.disk().fault = None;
            assert!(d.has_all_objects() || Store::new(d.root()).list_objects().is_ok());
        }
        s.pass_time(random(20) * 60_000);
    }
    for _ in 0..3 {
        assert_eq!(a.sync().status, Status::Active);
        assert_eq!(b.sync().status, Status::Active);
    }
    assert_eq!(a.items(), b.items());
    assert!(a.has_all_objects() && b.has_all_objects());
    let mut c = other(&s, 3);
    c.engine.join().unwrap();
    assert!(c.unlock(PW));
    c.sync();
    assert_eq!(c.items(), a.items());
    assert!(c.has_all_objects());
}

/// The same through the encrypted tunnel, with the real entry block.
#[test]
fn a_new_phone_needs_the_code_and_the_password_only() {
    let server = Arc::new(FakeServer::new(128));
    let connect = |n: u8| {
        let code = server.pairing();
        let secret = DeviceSecret::generate().unwrap();
        let client = Client::new(server.clone(), code.server.clone(), secret);
        assert_eq!(client.pair(&Admission::Token(code.token)), Ok(true));
        (Arc::new(client), n)
    };
    let device = |client: &Arc<Client>, key: LinkKey, n: u8| {
        let info = DeviceInfo {
            public_key: [n; 32],
            model: "iPhone".into(),
            name: None,
            app: "1".into(),
        };
        let dir = std::env::temp_dir().join(format!("ze-parts-{}", rand_name()));
        PackStore::new(client.clone(), key, server.pk, info, dir)
    };
    let copy = |k: &LinkKey| LinkKey::restore(*k.expose_for_keychain());

    // first phone: empty server
    let (ca, _) = connect(1);
    let key = LinkKey::generate().unwrap();
    ca.claim(copy(&key)).unwrap();
    let sa = Arc::new(device(&ca, copy(&key), 1));
    let a = Device::on(sa.clone() as Arc<dyn Remote>).with_vault();
    let header = a.header();
    let sealed = a.v().link_entry(&key, &server.pk).unwrap();
    assert_eq!(sealed[..HEADER_LEN], header);
    sa.set_entry(&sealed);
    a.import(b"a photo");
    a.import(&vec![3; 9 << 20]);
    a.engine.enable(a.v(), false).unwrap();
    assert_eq!(a.sync().status, Status::Active);

    // new phone: code, then password, checked on the phone
    let (cb, _) = connect(2);
    assert!(cb.info().unwrap().open.is_none());
    let entry = cb.entry().unwrap().unwrap();
    let open = |pw: &str| open_with_password(&entry, pw, &server.pk);
    assert_eq!(open("wrong password").err(), Some(Error::WrongPassword));
    let typo = open_with_recovery(&entry, "nonsense", &server.pk);
    assert_eq!(typo.err(), Some(Error::RecoveryKeyFormat));
    let found = open(PW).unwrap();
    assert_eq!(*found.expose_for_keychain(), *key.expose_for_keychain());
    cb.set_link_key(Some(copy(&found)));
    let mut b = Device::on(Arc::new(device(&cb, found, 2)));
    b.engine.join().unwrap();
    assert!(b.unlock(PW));
    assert_eq!(b.sync().status, Status::Active);
    assert_eq!(b.items(), a.items());
    assert!(b.has_all_objects());

    // a third phone puts its own vault in place of this one
    let (cd, _) = connect(3);
    cd.set_link_key(Some(copy(&key)));
    let sd = Arc::new(device(&cd, copy(&key), 3));
    let d = Device::on(sd.clone() as Arc<dyn Remote>).with_vault();
    d.import(b"another vault");
    sd.set_entry(&d.v().link_entry(&key, &server.pk).unwrap());
    let occupied = d.engine.enable(d.v(), false);
    assert_eq!(occupied.err(), Some(Error::RemoteOccupied));
    d.engine.enable(d.v(), true).unwrap();
    assert_eq!(d.sync().status, Status::Active);
    let entry = cd.entry().unwrap().unwrap();
    assert_eq!(entry[..HEADER_LEN], d.header());
    let opened = d.v().link_key_from(&entry, &server.pk).unwrap();
    assert!(opened.is_some(), "sealed for the vault that is there now");
    assert!(a.v().link_key_from(&entry, &server.pk).unwrap().is_none());
    assert_eq!(b.sync().status, Status::Paused(Pause::Replaced));

    // revoked on the admin page
    let gone = server.m.lock().unwrap().device_list();
    gone.iter().for_each(|d| server.revoke(d));
    assert_eq!(a.sync().status, Status::Paused(Pause::Revoked));
    assert!(a.has_all_objects());
}

#[test]
fn a_purge_over_the_server_survives_every_lost_request() {
    for at in 1..=2 {
        for fault in [Fault::Before, Fault::After] {
            let (s, mut a, mut b) = pair();
            a.v().set_duress(PW, DURESS).unwrap();
            a.sync();
            b.sync();
            b.lock();
            let order = a.panic().unwrap();
            let out = store(Arc::new(s.clone()), 1);
            let next = s.disk().count + at;
            s.disk().fault = Some((next, fault));
            let mut tries = 0;
            while out.purge(&order).is_err() && s.disk().purge.is_none() {
                tries += 1;
                assert!(tries < 4);
            }
            s.disk().fault = None;
            assert!(s.disk().data.is_empty() && s.disk().entry.is_none());
            assert_eq!(b.sync().notices, [LinkNotice::Purged]);
            b.assert_destroyed();
        }
    }
}

/// Through the tunnel: the link key is void after the purge, the order arrives all the same.
#[test]
fn every_phone_of_the_server_hears_of_a_purge() {
    let server = Arc::new(FakeServer::new(64));
    let key = LinkKey::generate().unwrap();
    let copy = |k: &LinkKey| LinkKey::restore(*k.expose_for_keychain());
    let connect = |n: u8| {
        let code = server.pairing();
        let secret = DeviceSecret::generate().unwrap();
        let client = Arc::new(Client::new(server.clone(), code.server.clone(), secret));
        client.pair(&Admission::Token(code.token)).unwrap();
        let info = DeviceInfo {
            public_key: [n; 32],
            model: "iPhone".into(),
            name: None,
            app: "1".into(),
        };
        let dir = std::env::temp_dir().join(format!("ze-parts-{}", rand_name()));
        let store = PackStore::new(client.clone(), copy(&key), server.pk, info, dir);
        (client, Arc::new(store))
    };
    let (ca, sa) = connect(1);
    ca.claim(copy(&key)).unwrap();
    let mut a = Device::on(sa.clone() as Arc<dyn Remote>).with_vault();
    sa.set_entry(&a.v().link_entry(&key, &server.pk).unwrap());
    a.import(b"a photo");
    a.v().set_duress(PW, DURESS).unwrap();
    a.engine.enable(a.v(), false).unwrap();
    a.sync();
    let (cb, sb) = connect(2);
    cb.set_link_key(Some(copy(&key)));
    let mut b = Device::on(sb);
    b.engine.join().unwrap();
    assert!(b.unlock(PW));
    b.sync();
    b.lock();

    let order = a.panic().unwrap();
    assert_eq!(cb.purge_order(), Ok(None));
    server.m.lock().unwrap().lose_answers = 1;
    // the answer is lost: the next try finds it done
    let _ = sa.purge(&order);
    sa.purge(&order).unwrap();
    ca.leave().unwrap();
    assert_eq!(cb.purge_order(), Ok(Some(order)));
    let r = b.sync();
    assert_eq!(
        (r.status, r.notices),
        (Status::Off, vec![LinkNotice::Purged])
    );
    b.assert_destroyed();
    assert!(server.m.lock().unwrap().data.is_empty());
}

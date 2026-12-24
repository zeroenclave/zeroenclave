use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_1024};
use serde_json::Value as J;

use super::client::{Admission, Client, HeaderExtra, Report, Transport};
use super::fake::{FakeServer, AWAY, CODE, HOME};
use super::keys::{entry_header, with_header, LinkKey};
use super::zelt::keys::{server_fp, DeviceSecret};
use super::zelt::pairing::{self, PairingCode, Server};
use super::zelt::tunnel::{responder, Handshake, CT_LEN};
use super::{ServerError, ENTRY_LEN, HEADER_LEN, HEADER_REGION, SLOT};
use crate::cbor::Value;
use crate::keys::VaultKey;
use crate::rng::RandomSource;

pub(super) fn load(name: &str) -> J {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../test-vectors");
    serde_json::from_str(&std::fs::read_to_string(dir.join(name)).unwrap()).unwrap()
}

pub(super) fn hx(v: &J) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

pub(super) fn arr<const N: usize>(v: &J) -> [u8; N] {
    hx(v).try_into().unwrap()
}

/// SHA-256(seed || u64_be(counter)) stream, as in test-vectors/check.py.
pub(super) fn stream(seed: &[u8], n: usize) -> Vec<u8> {
    let blocks = (0u64..).flat_map(|c| super::zelt::keys::sha256(&[seed, &c.to_be_bytes()]));
    blocks.take(n).collect()
}

pub(super) struct Fixed(pub Vec<u8>);
impl RandomSource for Fixed {
    fn fill(&mut self, buf: &mut [u8]) -> crate::Result<()> {
        buf.copy_from_slice(&self.0);
        Ok(())
    }
}

#[test]
fn entry_vectors() {
    let v = load("server-entry.json");
    let lk = LinkKey::restore(arr(&v["lk"]));
    let vk = VaultKey::from_bytes(arr(&v["vk_main"]));
    let fp = arr(&v["server_fp"]);
    let header = stream(b"link-entry-header", HEADER_LEN);
    let entry = lk
        .seal_entry_with(&header, &vk, &fp, &mut Fixed(hx(&v["nonce"])))
        .unwrap();
    assert_eq!(entry.len(), ENTRY_LEN);
    assert_eq!(entry[HEADER_LEN..], hx(&v["sealed"]));
    let sha = super::zelt::keys::sha256(&[&entry]);
    assert_eq!(hex::encode(sha), v["entry_sha256"].as_str().unwrap());
    assert_eq!(entry_header(&entry), Some(&header[..]));

    let open = |e: &[u8], vk: &VaultKey, fp: &[u8; 32]| {
        LinkKey::open_entry_with(e, vk, fp).map(|k| k.expose_for_keychain().to_vec())
    };
    assert_eq!(open(&entry, &vk, &fp), Some(hx(&v["lk"])));
    // another vault, another server, a changed byte, another length
    assert_eq!(open(&entry, &VaultKey::from_bytes([1; 32]), &fp), None);
    assert_eq!(open(&entry, &vk, &[1; 32]), None);
    let mut bad = entry.clone();
    bad[ENTRY_LEN - 1] ^= 1;
    assert_eq!(open(&bad, &vk, &fp), None);
    assert_eq!(open(&entry[1..], &vk, &fp), None);
    // a new header keeps the sealed key
    let moved = with_header(&entry, &[9; HEADER_LEN]).unwrap();
    assert_eq!(open(&moved, &vk, &fp), Some(hx(&v["lk"])));

    assert_eq!(lk.access_key().to_vec(), hx(&v["access_key"]));
}

#[test]
fn pairing_vectors() {
    let v = load("server-codes.json");
    let text = v["pair_qr"].as_str().unwrap();
    let code = pairing::parse(text).unwrap();
    assert_eq!(code.server.pk.to_vec(), hx(&v["server_id"]));
    assert_eq!(code.token.to_vec(), hx(&v["token"]));
    assert_eq!(code.server.pins, [arr::<32>(&v["spki_fp"])]);
    let want = ["https://192.168.1.20:8443", "https://link.example.org"];
    assert_eq!(code.server.addresses, want);
    assert_eq!(pairing::encode(&code).unwrap(), text);
    assert_eq!(
        pairing::parse(&format!("  {}\n", text.to_lowercase())),
        Some(code)
    );
    for bad in ["pair_qr_bad_checksum", "pair_qr_bad_padding"] {
        assert_eq!(pairing::parse(v[bad].as_str().unwrap()), None, "{bad}");
    }
    for bad in ["", "ZELP1", "ZELP1:", "ZELK1:ABCD", "https://x.org", "ä"] {
        assert_eq!(pairing::parse(bad), None, "{bad}");
    }
    let pk = arr(&v["server_id"]);
    assert_eq!(
        pairing::comparison(&pk),
        v["server_compare"].as_str().unwrap()
    );
    assert_eq!(server_fp(&pk).to_vec(), hx(&v["server_fp"]));
    let dev: [u8; 32] = arr(&v["device_id"]);
    let fp = super::zelt::keys::device_fp(&dev);
    assert_eq!(fp.to_vec(), hx(&v["device_fp"]));
    assert_eq!(
        pairing::device_short(&dev),
        v["device_short"].as_str().unwrap()
    );
}

#[test]
fn addresses() {
    for good in [
        "https://a",
        "https://link.example.org",
        "https://10.0.0.5:8444",
        "https://[fd00::1]",
        "https://[fd00::1]:8443",
    ] {
        assert!(pairing::valid_address(good), "{good}");
    }
    for bad in [
        "http://a.org",
        "https://",
        "https://a.org/",
        "https://a.org/x",
        "https://a.org?x",
        "https://u@a.org",
        "https://a.org:0",
        "https://a.org:99999",
        "https://a.org:",
        "https://a.org:+1",
        "https://[fd00::1",
        "https://a b",
    ] {
        assert!(!pairing::valid_address(bad), "{bad}");
    }
}

#[test]
fn tunnel_vectors() {
    let v = load("zelt.json");
    let key = |k: &str| arr::<32>(&v[k]);
    let device = DeviceSecret::restore(key("device_key"));
    assert_eq!(device.public(), key("device_id"));
    assert_eq!(
        *super::zelt::keys::token_key(&key("token")),
        key("token_key")
    );
    let code = v["code"].as_str().unwrap();
    assert_eq!(*super::zelt::keys::code_key(code), key("code_key"));
    let sid: [u8; 8] = arr(&v["sid"]);
    for (name, c) in v["cases"].as_object().unwrap() {
        let psk = arr(&c["psk"]);
        let start = || {
            let kem = DecapsulationKey::new(&ML_KEM_1024, &hx(&c["dk"])).unwrap();
            let (nd, ek) = (arr(&c["nd"]), hx(&c["ek"]));
            Handshake::start_with(&psk, &hx(&c["hello"]), &nd, kem, &ek).unwrap()
        };
        let (hs, frame) = start();
        let msg1 = hx(&c["msg1"]);
        assert_eq!(frame, [&[1], &msg1[..]].concat(), "{name}");
        let answer = [&[2], &hx(&c["msg2"])[..]].concat();
        let (mut ch, welcome) = hs.finish(&answer).unwrap();
        assert_eq!(welcome, hx(&c["welcome"]));
        assert_eq!(ch.hash().to_vec(), hx(&c["hash"]));

        // any change, another length, or a server without the right key
        for i in 0..answer.len() {
            let mut bad = answer.clone();
            bad[i] ^= 1;
            assert!(start().0.finish(&bad).is_err(), "{name} {i}");
        }
        assert!(start().0.finish(&answer[..20]).is_err());
        assert!(responder::is_from(&psk, &msg1) && !responder::is_from(&[1; 32], &msg1));
        let forged = responder::respond(&[1; 32], &msg1, &[2; 32], &welcome).0;
        assert!(start().0.finish(&[&[2], &forged[..]].concat()).is_err());

        // the right key, but not the ML-KEM secret of this session
        let other = responder::respond(&psk, &msg1, &[2; 32], &welcome).0;
        let mut mixed = [&[2], &other[..]].concat();
        mixed[33..33 + CT_LEN].copy_from_slice(&answer[33..33 + CT_LEN]);
        assert!(start().0.finish(&mixed).is_err());

        if name != "paired" {
            let req = [
                ("op", Value::text("enroll")),
                ("key", Value::bytes(&key("device_key"))),
            ];
            let req = crate::cbor::encode(&Value::map(req)).unwrap();
            assert_eq!(ch.seal(&sid, &req).unwrap(), hx(&c["enroll"]), "{name}");
            continue;
        }
        assert_eq!(v["requests"].as_array().unwrap().len(), 3);
        for q in v["requests"].as_array().unwrap() {
            let plain = q["plain"].as_str().map(|p| hex::decode(p).unwrap());
            let plain = plain.unwrap_or_else(|| {
                let data = stream(b"zelt-long", 65_519 + 100);
                let long = [("op", Value::text("x")), ("data", Value::bytes(&data))];
                crate::cbor::encode(&Value::map(long)).unwrap()
            });
            let sha = |b: &[u8]| hex::encode(super::zelt::keys::sha256(&[b]));
            assert_eq!(sha(&plain), q["plain_sha256"].as_str().unwrap());
            ch.set_next_send(q["n"].as_u64().unwrap());
            let frame = ch.seal(&sid, &plain).unwrap();
            assert_eq!(sha(&frame), q["frame_sha256"].as_str().unwrap());
        }
        let answers = v["responses"].as_array().unwrap();
        for a in answers {
            assert_eq!(ch.open(&hx(&a["frame"])).unwrap().to_vec(), hx(&a["plain"]));
        }
        // replayed, cut
        let last = hx(&answers.last().unwrap()["frame"]);
        assert_eq!(ch.open(&last).err(), Some(ServerError::Protocol));
        assert_eq!(ch.open(&last[..5]).err(), Some(ServerError::Protocol));
        assert_eq!(ch.open(&[]).err(), Some(ServerError::Protocol));
    }
}

#[test]
fn typed_codes() {
    let code = Some("ABCDEFGHJK0112345678".to_owned());
    for text in [
        "ABCDE-FGHJK-01123-45678",
        " abcde fghjk oil23 45678 ",
        "ABCDEFGHJK0112345678",
    ] {
        assert_eq!(pairing::typed_code(text), code, "{text}");
    }
    for bad in [
        "",
        "12345678",
        "ABCDE-FGHJK-01123-4567",
        "ABCDE-FGHJK-01123-4567U",
    ] {
        assert_eq!(pairing::typed_code(bad), None, "{bad}");
    }
}

/// The answer to the pairing is lost; the code is used up, but this device is known by now.
#[test]
fn a_lost_answer_does_not_waste_the_pairing() {
    let server = Arc::new(FakeServer::new(4));
    let code = server.pairing();
    let a = client(&server, &code);
    // the answer to `enroll`; a lost handshake uses nothing up
    server.m.lock().unwrap().lose_after = Some(1);
    let first = a.pair(&Admission::Token(code.token));
    assert_eq!(first, Err(ServerError::Unavailable));
    assert_eq!(server.m.lock().unwrap().device_list().len(), 1);
    assert_eq!(a.pair(&Admission::Token(code.token)), Ok(false));
    a.info().unwrap();
    let b = client(&server, &code);
    let again = b.pair(&Admission::Token(code.token));
    assert_eq!(again, Err(ServerError::Refused), "for one device only");
}

fn client(server: &Arc<FakeServer>, code: &PairingCode) -> Client {
    let device = DeviceSecret::generate().unwrap();
    Client::new(server.clone(), code.server.clone(), device)
}

fn lk(b: u8) -> LinkKey {
    LinkKey::restore([b; 32])
}

/// Server with a vault, and the device that put it there.
fn set_up() -> (Arc<FakeServer>, Client) {
    let server = Arc::new(FakeServer::new(4));
    let code = server.pairing();
    let a = client(&server, &code);
    assert_eq!(a.pair(&Admission::Token(code.token)), Ok(true));
    assert!(!a.info().unwrap().init);
    a.claim(lk(1)).unwrap();
    let v = a.stat(1, 1).unwrap()[0];
    let extra = HeaderExtra {
        entry: Some(vec![5; ENTRY_LEN]),
        access: None,
    };
    a.write_with(1, &v, vec![1; HEADER_REGION], extra).unwrap();
    (server, a)
}

#[test]
fn first_device_sets_up_the_vault() {
    let (server, a) = set_up();
    let info = a.info().unwrap();
    assert!(info.init);
    assert_eq!(info.open.unwrap().slots, 4);
    assert_eq!(info.version, "1.0.0");
    assert_eq!(a.connected_to().as_deref(), Some(HOME));

    let v = a.stat(2, 2).unwrap();
    let data: Vec<u8> = (0..SLOT).map(|i| (i % 251) as u8).collect();
    let new = a.write(2, &v[0], data.clone()).unwrap();
    assert_eq!(a.read(2).unwrap(), (data.clone(), new));
    assert_eq!(a.write(2, &v[0], data), Err(ServerError::Stale(new)));
    assert_eq!(
        a.write(2, &new, vec![0; 10]),
        Err(ServerError::NotAllowed),
        "checked before sending"
    );
    let scrubbed = a.scrub(2, &new).unwrap();
    assert_ne!(scrubbed, new);
    assert_eq!(a.grow(181), Err(ServerError::NoSpace));
    server.m.lock().unwrap().disk = 1000;
    assert_eq!(a.grow(181), Ok(181));
    a.report(&Report {
        used: 3,
        model: "iPhone".into(),
        app: "1".into(),
        name: None,
    })
    .unwrap();
    // new addresses and pins are taken over
    assert_eq!(a.follow(&info).pins, [[4; 32]]);
    a.close();
    assert_eq!(a.connected_to(), None);
}

#[test]
fn nothing_but_the_entry_block_without_the_link_key() {
    let (server, _a) = set_up();
    let code = server.pairing();
    let b = client(&server, &code);
    assert_eq!(b.pair(&Admission::Code(CODE.into())), Ok(true));
    let info = b.info().unwrap();
    assert!(info.init);
    assert_eq!(info.open, None);
    assert_eq!(b.entry().unwrap(), Some(vec![5; ENTRY_LEN]));
    assert_eq!(b.read(1), Err(ServerError::Locked));
    assert_eq!(b.claim(lk(2)), Err(ServerError::NotAllowed));
    b.set_link_key(Some(lk(2)));
    assert_eq!(b.read(1), Err(ServerError::Locked), "wrong link key");
    b.set_link_key(Some(lk(1)));
    assert_eq!(b.read(1).unwrap().0, vec![1; HEADER_REGION]);
}

#[test]
fn a_linked_device_lets_another_one_in() {
    let (server, a) = set_up();
    let (token, _) = a.invite().unwrap();
    let text = pairing::encode(&PairingCode {
        server: a.server(),
        token,
    })
    .unwrap();
    let code = pairing::parse(&text).unwrap();
    let b = client(&server, &code);
    assert_eq!(b.pair(&Admission::Token(code.token)), Ok(true));
    b.set_link_key(Some(lk(1)));
    let devices = b.devices().unwrap();
    assert_eq!(devices.len(), 2);
    assert_eq!(devices.iter().filter(|(_, me)| *me).count(), 1);
    let c = client(&server, &code);
    assert_eq!(
        c.pair(&Admission::Token(code.token)),
        Err(ServerError::Refused)
    );
    a.invite().unwrap();
    a.cancel_invite().unwrap();
    assert_eq!(c.pair(&Admission::Token(token)), Err(ServerError::Refused));
}

#[test]
fn a_new_link_key_is_noticed() {
    let (_server, a) = set_up();
    let v = a.stat(0, 1).unwrap()[0];
    let extra = HeaderExtra {
        entry: Some(vec![6; ENTRY_LEN]),
        access: Some(*lk(9).access_key()),
    };
    a.write_with(0, &v, vec![2; HEADER_REGION], extra).unwrap();
    assert!(a.read(0).is_ok(), "the writing session goes on");
    a.close();
    assert_eq!(a.read(0), Err(ServerError::Locked));
    a.set_link_key(None);
    assert_eq!(a.entry().unwrap(), Some(vec![6; ENTRY_LEN]));
    a.set_link_key(Some(lk(9)));
    assert!(a.read(0).is_ok());
}

#[test]
fn survives_restarts_lost_answers_and_changing_networks() {
    let (server, a) = set_up();
    server.restart();
    let before = server.m.lock().unwrap().handshakes;
    assert_eq!(a.read(1).unwrap().0.len(), HEADER_REGION);
    assert_eq!(server.m.lock().unwrap().handshakes, before + 1);

    // away from home: the second address; nobody there: unavailable, and back again
    server.m.lock().unwrap().reachable.remove(HOME);
    assert_eq!(a.info().err(), Some(ServerError::Unavailable));
    a.info().unwrap();
    assert_eq!(a.connected_to().as_deref(), Some(AWAY));
    server.m.lock().unwrap().reachable.clear();
    assert_eq!(a.info().err(), Some(ServerError::Unavailable));
    server.m.lock().unwrap().reachable.insert(HOME.into());
    a.info().unwrap();

    // written, but the answer got lost: a repetition is told, not done twice
    let v = a.stat(2, 1).unwrap()[0];
    server.m.lock().unwrap().lose_answers = 1;
    let write = || a.write(2, &v, vec![3; SLOT]);
    assert_eq!(write(), Err(ServerError::Unavailable));
    assert!(matches!(write(), Err(ServerError::Stale(_))));
    assert_eq!(a.read(2).unwrap().0, vec![3; SLOT]);
}

#[test]
fn a_revoked_device_is_told() {
    let (server, a) = set_up();
    let me = {
        let d = a.devices().unwrap();
        assert_eq!(d.len(), 1);
        d[0].0
    };
    let devices: Vec<_> = server.m.lock().unwrap().device_list();
    let pk = devices
        .into_iter()
        .find(|d| super::zelt::keys::device_fp(d) == me)
        .unwrap();
    server.revoke(&pk);
    assert_eq!(a.info().err(), Some(ServerError::Refused));
}

/// Somebody else answers at the address: never mistaken for the server.
#[test]
fn a_stranger_at_the_address_is_skipped() {
    struct Stranger(Arc<FakeServer>, u16);
    impl Transport for Stranger {
        fn post(&self, url: &str, body: Vec<u8>, t: Duration) -> Option<(u16, Vec<u8>)> {
            if url.starts_with(HOME) {
                return Some((self.1, b"<html>router</html>".to_vec()));
            }
            self.0.post(url, body, t)
        }
    }
    for status in [200, 301, 403, 404, 429, 500] {
        let server = Arc::new(FakeServer::new(4));
        let code = server.pairing();
        let t = Arc::new(Stranger(server.clone(), status));
        let a = Client::new(t, code.server.clone(), DeviceSecret::generate().unwrap());
        assert_eq!(a.pair(&Admission::Token(code.token)), Ok(true), "{status}");
        assert_eq!(a.connected_to().as_deref(), Some(AWAY));
    }
    // a server with another key cannot take its place
    let server = Arc::new(FakeServer::new(4));
    let wrong = Server {
        pk: [8; 32],
        ..server.pairing().server
    };
    let token = Admission::Token(server.pairing().token);
    let a = Client::new(
        server.clone(),
        wrong.clone(),
        DeviceSecret::generate().unwrap(),
    );
    assert_eq!(a.pair(&token), Err(ServerError::Protocol));
    // a typed code says which server it is; nobody else can answer to it
    server.pairing();
    let a = Client::new(server.clone(), wrong, DeviceSecret::generate().unwrap());
    let code = CODE.to_lowercase();
    assert_eq!(a.pair(&Admission::Code(code)), Ok(true));
    assert_eq!(a.server().pk, server.pk);
    let wrong = Admission::Code("00000-00000-00000-00000".into());
    let b = client(&server, &server.pairing());
    assert_eq!(b.pair(&wrong), Err(ServerError::Refused));
}

#[test]
fn leaving_takes_only_this_device_off_the_list() {
    let (server, a) = set_up();
    let code = server.pairing();
    let b = client(&server, &code);
    b.pair(&Admission::Token(code.token)).unwrap();
    b.leave().unwrap();
    assert_eq!(b.info().err(), Some(ServerError::Refused));
    assert_eq!(a.devices().unwrap().len(), 1);
}

#[test]
fn typed_addresses() {
    for (text, url) in [
        (" 192.168.1.20 ", Some("https://192.168.1.20")),
        (
            "Link.Example.org:8444/",
            Some("https://link.example.org:8444"),
        ),
        ("https://link.example.org", Some("https://link.example.org")),
        ("http://link.example.org", None),
        ("link.example.org/path", None),
        ("", None),
        ("12345678 90", None),
    ] {
        assert_eq!(pairing::typed_address(text).as_deref(), url, "{text}");
    }
}

//! A server in memory for tests: the same rules as the real one (link-server-api.md), plus
//! faults that can be injected.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Mutex;
use std::time::Duration;

use hmac::{Hmac, Mac};
use sha2::Sha256;

use super::client::Transport;
use super::zelt::keys::{code_key, device_fp, token_key, DeviceSecret};
use super::zelt::pairing::{PairingCode, Server};
use super::zelt::tunnel::responder;
use super::{ENTRY_LEN, HEADER_REGION, SLOT};
use crate::cbor::{self, Value};

pub const HOME: &str = "https://192.168.1.20";
pub const AWAY: &str = "https://link.example.org";
pub const CODE: &str = "ABCDE-FGHJK-MNPQR-STVWX";

struct Session {
    /// `None`: under a pairing key, for `enroll` only.
    device: Option<[u8; 32]>,
    up: [u8; 32],
    down: [u8; 32],
    hash: [u8; 32],
    last: Option<u64>,
    next: u64,
    proven: Option<[u8; 32]>,
}

#[derive(Default)]
pub struct State {
    /// Name and key.
    devices: HashMap<[u8; 32], [u8; 32]>,
    pairing: Vec<[u8; 32]>,
    sessions: HashMap<[u8; 8], Session>,
    counter: u64,
    pub entry: Option<Vec<u8>>,
    pub access: Option<[u8; 32]>,
    /// Slots that were written; the others hold zeros here and random bytes on a real server.
    pub data: BTreeMap<u64, Vec<u8>>,
    pub versions: Vec<u64>,
    /// Largest size the disk has room for.
    pub disk: u64,
    /// Addresses that answer.
    pub reachable: HashSet<String>,
    /// The next answers get lost after the server has done the work.
    pub lose_answers: u32,
    /// One answer gets lost, after this many have arrived.
    pub lose_after: Option<u32>,
    pub requests: Vec<String>,
    pub handshakes: u32,
    pub purge: Option<Vec<u8>>,
}

impl State {
    pub fn device_list(&self) -> Vec<[u8; 32]> {
        self.devices.keys().copied().collect()
    }
}

pub struct FakeServer {
    pub pk: [u8; 32],
    pub m: Mutex<State>,
}

type Reply = Option<(u16, Vec<u8>)>;

fn ver(n: u64) -> Vec<u8> {
    [&[7u8; 8][..], &n.to_be_bytes()].concat()
}

fn err(code: u64) -> Value {
    Value::map([("now", Value::Uint(1)), ("err", Value::Uint(code))])
}

fn ok(fields: Vec<(&str, Value)>) -> Value {
    let fields = fields.into_iter().map(|(k, v)| (Value::text(k), v));
    Value::map([
        ("now", Value::Uint(1)),
        ("ok", Value::Map(fields.collect())),
    ])
}

impl FakeServer {
    pub fn new(slots: usize) -> Self {
        Self {
            pk: [0x51; 32],
            m: Mutex::new(State {
                versions: vec![0; slots],
                disk: slots as u64,
                reachable: [HOME.to_owned(), AWAY.to_owned()].into(),
                ..State::default()
            }),
        }
    }

    /// What the admin page shows.
    pub fn pairing(&self) -> PairingCode {
        let token = [0x22; 32];
        let mut m = self.m.lock().unwrap();
        m.pairing = vec![*token_key(&token), *code_key(&CODE.replace('-', ""))];
        PairingCode {
            server: Server {
                pk: self.pk,
                addresses: vec![HOME.into(), AWAY.into()],
                pins: vec![[3; 32]],
            },
            token,
        }
    }

    /// Ends every session, like a restart.
    pub fn restart(&self) {
        let mut m = self.m.lock().unwrap();
        m.sessions.clear();
        m.versions.iter_mut().for_each(|v| *v += 1 << 32);
    }

    pub fn revoke(&self, device: &[u8; 32]) {
        let mut m = self.m.lock().unwrap();
        m.devices.remove(device);
        m.sessions.retain(|_, s| s.device != Some(*device));
    }

    fn handshake(&self, m: &mut State, msg: &[u8]) -> Reply {
        m.handshakes += 1;
        if msg.len() < 80 {
            return Some((403, vec![]));
        }
        let known = m.devices.values().find(|k| responder::is_from(k, msg));
        let known = known.copied();
        let pairing = m.pairing.iter().find(|k| responder::is_from(k, msg));
        let Some(psk) = known.or(pairing.copied()) else {
            return Some((403, vec![]));
        };
        let hello = cbor::decode(&responder::open_hello(&psk, msg)).unwrap();
        assert_eq!(hello, Value::map([("v", Value::Uint(1))]));
        let device = known.map(|key| DeviceSecret::restore(key).public());
        m.counter += 1;
        let sid = m.counter.to_be_bytes();
        let welcome = cbor::encode(&Value::map([
            ("v", Value::Uint(1)),
            ("sid", Value::bytes(&sid)),
            ("now", Value::Uint(1)),
            ("srv", Value::bytes(&self.pk)),
        ]))
        .unwrap();
        let ns = [m.counter as u8; 32];
        let (msg2, hash, up, down) = responder::respond(&psk, msg, &ns, &welcome);
        let session = Session {
            device,
            hash,
            up,
            down,
            last: None,
            next: 0,
            proven: None,
        };
        m.sessions.insert(sid, session);
        Some((200, [&[2u8], &msg2[..]].concat()))
    }

    fn transport(&self, m: &mut State, body: &[u8]) -> Reply {
        let sid: [u8; 8] = body[..8].try_into().unwrap();
        let first = u64::from_be_bytes(body[8..16].try_into().unwrap());
        let Some(mut s) = m.sessions.remove(&sid) else {
            return Some((404, vec![]));
        };
        if s.last.is_some_and(|l| first <= l) {
            m.sessions.insert(sid, s);
            return Some((409, vec![]));
        }
        let (mut plain, mut rest, mut n) = (Vec::new(), &body[16..], first);
        while !rest.is_empty() {
            let len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
            let Some(got) = responder::open_record(&s.up, n, &rest[2..2 + len]) else {
                return Some((400, vec![]));
            };
            plain.extend_from_slice(&got);
            rest = &rest[2 + len..];
            n += 1;
        }
        s.last = Some(n - 1);
        let req = cbor::decode(&plain).unwrap();
        m.requests
            .push(req.get("op").unwrap().as_str().unwrap().into());
        let answer = cbor::encode(&self.run(m, &mut s, &req)).unwrap();
        let mut out = vec![4u8];
        out.extend_from_slice(&s.next.to_be_bytes());
        for chunk in answer.chunks(65519) {
            let sealed = responder::seal_record(&s.down, s.next, chunk);
            out.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
            out.extend_from_slice(&sealed);
            s.next += 1;
        }
        m.sessions.insert(sid, s);
        Some((200, out))
    }

    fn run(&self, m: &mut State, s: &mut Session, req: &Value) -> Value {
        let uint = |k: &str| req.get(k).and_then(Value::as_u64);
        let bytes = |k: &str| req.get(k).and_then(Value::as_bytes);
        let slots = m.versions.len() as u64;
        let open = s.proven.is_some() && s.proven == m.access;
        let verify = |key: &[u8; 32]| {
            let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
            m.update(b"zeroenclave v1 zelt-access-proof");
            m.update(&s.hash);
            bytes("mac").is_some_and(|mac| m.verify_slice(mac).is_ok())
        };
        let op = req.get("op").unwrap().as_str().unwrap();
        assert_eq!(op == "enroll", s.device.is_none());
        match op {
            "enroll" => {
                let key: [u8; 32] = bytes("key").unwrap().try_into().unwrap();
                let device = DeviceSecret::restore(key).public();
                let new = !m.devices.contains_key(&device);
                if new && m.pairing.is_empty() {
                    return err(4);
                }
                if new {
                    m.pairing.clear();
                    m.devices.insert(device, key);
                }
                ok(vec![("new", Value::Bool(new))])
            }
            "info" => {
                let mut f = vec![
                    ("init", Value::Bool(m.entry.is_some())),
                    (
                        "purge",
                        m.purge.as_deref().map_or(Value::Null, Value::bytes),
                    ),
                    ("open", Value::Bool(open)),
                    (
                        "addr",
                        Value::Array(vec![Value::text(HOME), Value::text(AWAY)]),
                    ),
                    ("pins", Value::Array(vec![Value::bytes(&[4; 32])])),
                    ("ver", Value::text("1.0.0")),
                ];
                if open {
                    f.extend([
                        ("slots", Value::Uint(slots)),
                        ("target", Value::Uint(slots)),
                        ("res", Value::Uint(0)),
                        ("room", Value::Bool(m.disk > slots)),
                    ]);
                }
                ok(f)
            }
            "entry" => ok(vec![(
                "entry",
                m.entry.as_deref().map_or(Value::Null, Value::bytes),
            )]),
            "claim" => {
                let pk: [u8; 32] = bytes("key").unwrap().try_into().unwrap();
                if m.entry.is_some() || !verify(&pk) {
                    return err(4);
                }
                m.access = Some(pk);
                s.proven = Some(pk);
                ok(vec![])
            }
            "prove" => match m.access {
                Some(pk) if verify(&pk) => {
                    s.proven = Some(pk);
                    ok(vec![])
                }
                _ => err(4),
            },
            "close" => ok(vec![]),
            "leave" => {
                m.devices.remove(&s.device.unwrap());
                ok(vec![])
            }
            _ if !open => err(7),
            "purge" => {
                m.purge = Some(bytes("order").unwrap().to_vec());
                m.entry = None;
                m.access = None;
                m.data.clear();
                ok(vec![])
            }
            "stat" => {
                let (from, n) = (uint("from").unwrap(), uint("n").unwrap());
                if from + n > slots {
                    return err(2);
                }
                let v = (from..from + n).map(|i| Value::bytes(&ver(m.versions[i as usize])));
                ok(vec![("v", Value::Array(v.collect()))])
            }
            "read" => {
                let slot = uint("slot").unwrap();
                if slot >= slots {
                    return err(2);
                }
                let len = if slot < 2 { HEADER_REGION } else { SLOT };
                let data = m.data.get(&slot).cloned().unwrap_or_else(|| vec![0; len]);
                ok(vec![
                    ("v", Value::bytes(&ver(m.versions[slot as usize]))),
                    ("data", Value::Bytes(data)),
                ])
            }
            op @ ("write" | "scrub") => {
                let slot = uint("slot").unwrap();
                if slot >= slots {
                    return err(2);
                }
                let now = m.versions[slot as usize];
                if bytes("exp") != Some(&ver(now)) {
                    return Value::map([
                        ("now", Value::Uint(1)),
                        ("err", Value::Uint(3)),
                        ("v", Value::bytes(&ver(now))),
                    ]);
                }
                if op == "scrub" {
                    m.data.remove(&slot);
                } else {
                    m.data.insert(slot, bytes("data").unwrap().to_vec());
                    if let Some(e) = bytes("entry").filter(|_| slot < 2) {
                        assert!(e.is_empty() || e.len() == ENTRY_LEN);
                        m.entry = Some(e.to_vec()).filter(|e| !e.is_empty());
                    }
                    if let Some(a) = bytes("access").filter(|_| slot < 2) {
                        m.access = Some(a.try_into().unwrap());
                        s.proven = m.access;
                    }
                }
                m.versions[slot as usize] = now + 1;
                ok(vec![("v", Value::bytes(&ver(now + 1)))])
            }
            "grow" => {
                let t = uint("slots").unwrap();
                if t > m.disk {
                    return err(5);
                }
                if t < slots {
                    return err(4);
                }
                m.versions.resize(t as usize, 0);
                ok(vec![("target", Value::Uint(t))])
            }
            "report" => ok(vec![]),
            "devices" => ok(vec![(
                "d",
                Value::Array(
                    m.devices
                        .iter()
                        .map(|d| {
                            Value::map([
                                ("fp", Value::bytes(&device_fp(d.0))),
                                ("me", Value::Bool(Some(*d.0) == s.device)),
                            ])
                        })
                        .collect(),
                ),
            )]),
            "invite" => {
                if req.get("cancel") == Some(&Value::Bool(true)) {
                    m.pairing.clear();
                    return ok(vec![]);
                }
                m.pairing = vec![*token_key(&[0x33; 32])];
                ok(vec![
                    ("tok", Value::bytes(&[0x33; 32])),
                    ("exp", Value::Uint(600_000)),
                ])
            }
            _ => err(1),
        }
    }
}

impl Transport for FakeServer {
    fn post(&self, url: &str, body: Vec<u8>, _: Duration) -> Reply {
        let mut m = self.m.lock().unwrap();
        let base = url.strip_suffix("/v1/tunnel")?;
        if !m.reachable.contains(base) {
            return None;
        }
        let reply = match body[0] {
            1 => self.handshake(&mut m, &body[1..]),
            3 => self.transport(&mut m, &body[1..]),
            _ => Some((400, vec![])),
        };
        match m.lose_after {
            Some(0) => {
                m.lose_after = None;
                return None;
            }
            Some(n) => m.lose_after = Some(n - 1),
            None => {}
        }
        if m.lose_answers > 0 {
            m.lose_answers -= 1;
            return None;
        }
        reply
    }
}

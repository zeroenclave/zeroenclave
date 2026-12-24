//! Requests to the server (link-server-api.md §7) over one tunnel session at a time.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use zeroize::Zeroizing;

use super::keys::LinkKey;
use super::zelt::keys::{code_key, token_key, DeviceSecret};
use super::zelt::pairing::{typed_code, valid_address, Server};
use super::zelt::tunnel::{Channel, Handshake};
use super::{ServerError, ServerResult, ENTRY_LEN, SLOT};
use crate::cbor::{self, Value};

/// Most slots a server vault can have: 16 TiB in slots of 8 MiB.
pub const MAX_SLOTS: u64 = 1 << 21;

/// Away from home the local address does not answer; a short limit moves on quickly.
const NEXT_ADDRESS_TIMEOUT: Duration = Duration::from_secs(4);
/// The last address gets the time a weak connection needs.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Without any progress, not for the whole transfer.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// HTTPS, implemented by the platform. Knows nothing of what it carries. TLS is only the outer
/// layer: the platform accepts a valid certificate or one of the pins (crypto §6.9.5).
pub trait Transport: Send + Sync {
    /// Status and body, or `None` if there was no complete answer. `timeout` limits how long
    /// nothing moves, not the whole request.
    fn post(&self, url: &str, body: Vec<u8>, timeout: Duration) -> Option<(u16, Vec<u8>)>;
}

/// What lets an unknown device in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    /// From a QR code.
    Token([u8; 32]),
    /// Typed in from the admin page; the server then says what its name is.
    Code(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    /// A vault is on the server.
    pub init: bool,
    pub addresses: Vec<String>,
    pub pins: Vec<[u8; 32]>,
    pub version: String,
    /// Only after the link key is proven.
    pub open: Option<OpenInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenInfo {
    pub slots: u64,
    pub target: u64,
    pub reserved: u64,
    /// The next growth stage fits on the server's disk.
    pub room: bool,
}

/// What the admin page shows about this device (sync.md §12.10).
#[derive(Debug, Clone)]
pub struct Report {
    pub used: u64,
    pub model: String,
    pub app: String,
    pub name: Option<String>,
}

/// Parts of a header write beside the record (API §6.6).
#[derive(Debug, Clone, Default)]
pub struct HeaderExtra {
    /// New entry block; empty removes it.
    pub entry: Option<Vec<u8>>,
    /// New access key, after the link key has changed.
    pub access: Option<[u8; 32]>,
}

struct Session {
    base: String,
    sid: [u8; 8],
    channel: Channel,
}

pub struct Client {
    transport: Arc<dyn Transport>,
    server: Mutex<Server>,
    device: DeviceSecret,
    link_key: Mutex<Option<LinkKey>>,
    session: Mutex<Option<Session>>,
    /// Server time of the latest answer, ms.
    now: AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn version(v: Option<&Value>) -> ServerResult<[u8; 16]> {
    v.and_then(Value::as_bytes)
        .and_then(|b| b.try_into().ok())
        .ok_or(ServerError::Protocol)
}

impl Client {
    pub fn new(transport: Arc<dyn Transport>, server: Server, device: DeviceSecret) -> Self {
        Self {
            transport,
            server: Mutex::new(server),
            device,
            link_key: Mutex::new(None),
            session: Mutex::new(None),
            now: AtomicU64::new(0),
        }
    }

    pub fn now(&self) -> u64 {
        self.now.load(Ordering::Relaxed)
    }

    pub fn server(&self) -> Server {
        lock(&self.server).clone()
    }

    /// Takes the link key for this and later sessions; `None` goes back to a locked session.
    pub fn set_link_key(&self, key: Option<LinkKey>) {
        *lock(&self.link_key) = key;
        *lock(&self.session) = None;
    }

    /// The address of the current session.
    pub fn connected_to(&self) -> Option<String> {
        lock(&self.session).as_ref().map(|s| s.base.clone())
    }

    /// First contact: registers this device. True if the server has just let it in, false if it
    /// knew the device already.
    pub fn pair(&self, admission: &Admission) -> ServerResult<bool> {
        let mut session = lock(&self.session);
        let new = match self.enroll(admission) {
            // used up by this device, if only the answer got lost on the way
            Err(ServerError::Refused) => false,
            r => r?,
        };
        let s = self.handshake(None);
        *session = Some(if new {
            s?
        } else {
            s.map_err(|_| ServerError::Refused)?
        });
        Ok(new)
    }

    /// Hands the device key over, in a session of its own under the pairing key. The key of that
    /// session is also from ML-KEM, so the code does not open a recording of it later.
    fn enroll(&self, admission: &Admission) -> ServerResult<bool> {
        let mut s = self.handshake(Some(admission))?;
        let key = Value::bytes(self.device.secret());
        let req = Value::map([("op", Value::text("enroll")), ("key", key)]);
        let plain = cbor::encode(&req).map_err(|_| ServerError::Protocol)?;
        let answer = self.exchange(&mut s, &Zeroizing::new(plain))?;
        let answer = fields(answer.ok_or(ServerError::Protocol)?);
        match answer.map(|a| a.get("new").cloned()) {
            Ok(Some(Value::Bool(new))) => Ok(new),
            Ok(_) => Err(ServerError::Protocol),
            // another device was faster
            Err(ServerError::NotAllowed) => Err(ServerError::Refused),
            Err(e) => Err(e),
        }
    }

    fn handshake(&self, admission: Option<&Admission>) -> ServerResult<Session> {
        let psk = match admission {
            Some(Admission::Token(t)) => token_key(t),
            Some(Admission::Code(c)) => code_key(&typed_code(c).ok_or(ServerError::Refused)?),
            None => Zeroizing::new(*self.device.secret()),
        };
        let server = self.server();
        let named = !matches!(admission, Some(Admission::Code(_)));
        let mut failure = ServerError::Unavailable;
        for (i, base) in server.addresses.iter().enumerate() {
            let last = i + 1 == server.addresses.len();
            let timeout = if last {
                CONNECT_TIMEOUT
            } else {
                NEXT_ADDRESS_TIMEOUT
            };
            match self.handshake_at(base, &psk, timeout) {
                Ok((s, id)) if !named || id == server.pk => {
                    lock(&self.server).pk = id;
                    return Ok(s);
                }
                // has the key, but is not the server of the QR code
                Ok(_) => return Err(ServerError::Protocol),
                Err(ServerError::Unavailable) => {}
                // Not authenticated: another network can have something else at this address,
                // so the next one is tried before a refusal counts.
                Err(e) if failure != ServerError::Refused => failure = e,
                Err(_) => {}
            }
        }
        Err(failure)
    }

    fn handshake_at(
        &self,
        base: &str,
        psk: &[u8; 32],
        timeout: Duration,
    ) -> ServerResult<(Session, [u8; 32])> {
        let hello = cbor::encode(&Value::map([("v", Value::Uint(1))]));
        let hello = hello.map_err(|_| ServerError::Protocol)?;
        let (hs, frame) = Handshake::start(psk, &hello)?;
        let url = format!("{base}/v1/tunnel");
        let body = match self.transport.post(&url, frame, timeout) {
            Some((200, body)) => body,
            Some((403, _)) => return Err(ServerError::Refused),
            Some((429, _)) => return Err(ServerError::Busy),
            Some((502..=504, _)) | None => return Err(ServerError::Unavailable),
            Some(_) => return Err(ServerError::Protocol),
        };
        let (channel, welcome) = hs.finish(&body)?;
        let w = cbor::decode(&welcome).map_err(|_| ServerError::Protocol)?;
        if w.get("v").and_then(Value::as_u64) != Some(1) {
            return Err(ServerError::Protocol);
        }
        let sid = w.get("sid").and_then(Value::as_bytes);
        let name = w.get("srv").and_then(Value::as_bytes);
        let name = name.and_then(|b| b.try_into().ok());
        let session = Session {
            base: base.to_owned(),
            sid: sid
                .and_then(|b| b.try_into().ok())
                .ok_or(ServerError::Protocol)?,
            channel,
        };
        Ok((session, name.ok_or(ServerError::Protocol)?))
    }

    /// One exchange in a session. `Ok(None)`: the session is gone, a new one may repeat it.
    fn exchange(&self, s: &mut Session, plain: &[u8]) -> ServerResult<Option<Value>> {
        let frame = s.channel.seal(&s.sid, plain)?;
        let url = format!("{}/v1/tunnel", s.base);
        match self.transport.post(&url, frame, REQUEST_TIMEOUT) {
            Some((200, body)) => {
                let plain = s.channel.open(&body)?;
                let answer = cbor::decode(&plain).map_err(|_| ServerError::Protocol)?;
                if let Some(now) = answer.get("now").and_then(Value::as_u64) {
                    self.now.store(now, Ordering::Relaxed);
                }
                Ok(Some(answer))
            }
            Some((400 | 404 | 409, _)) => Ok(None),
            Some((429, _)) => Err(ServerError::Busy),
            Some((502..=504, _)) | None => Err(ServerError::Unavailable),
            Some(_) => Err(ServerError::Protocol),
        }
    }

    /// A session for requests, with the link key proven if there is one.
    fn open_session(&self) -> ServerResult<Session> {
        let mut s = self.handshake(None)?;
        if let Some(key) = &*lock(&self.link_key) {
            let mac = key.proof(s.channel.hash());
            let req = Value::map([("op", Value::text("prove")), ("mac", Value::bytes(&mac))]);
            let plain = cbor::encode(&req).map_err(|_| ServerError::Protocol)?;
            let answer = self
                .exchange(&mut s, &plain)?
                .ok_or(ServerError::Protocol)?;
            match fields(answer) {
                Ok(_) => {}
                // another key now; the entry block tells which (sync.md §12.8)
                Err(ServerError::NotAllowed) => return Err(ServerError::Locked),
                Err(e) => return Err(e),
            }
        }
        Ok(s)
    }

    /// Runs one request, in a new session if the old one has ended. Repeating is safe: reads
    /// change nothing and every write names the version it replaces.
    fn request(&self, op: &str, args: Vec<(&str, Value)>) -> ServerResult<Value> {
        let mut map = vec![(Value::text("op"), Value::text(op))];
        map.extend(args.into_iter().map(|(k, v)| (Value::text(k), v)));
        let plain = cbor::encode(&Value::Map(map)).map_err(|_| ServerError::Protocol)?;
        let plain = Zeroizing::new(plain);
        let mut slot = lock(&self.session);
        for _ in 0..2 {
            let mut s = match slot.take() {
                Some(s) => s,
                None => self.open_session()?,
            };
            if let Some(answer) = self.exchange(&mut s, &plain)? {
                *slot = Some(s);
                return fields(answer);
            }
        }
        Err(ServerError::Protocol)
    }

    pub fn info(&self) -> ServerResult<Info> {
        let r = self.request("info", vec![])?;
        let bad = ServerError::Protocol;
        let flag = |k: &str| match r.get(k) {
            Some(Value::Bool(b)) => Ok(*b),
            _ => Err(ServerError::Protocol),
        };
        // No container is this large; a server that says so would make the app count to it.
        let uint = |k: &str| {
            r.get(k)
                .and_then(Value::as_u64)
                .filter(|n| *n <= MAX_SLOTS)
                .ok_or(ServerError::Protocol)
        };
        let items = |k: &str| {
            r.get(k)
                .and_then(Value::as_array)
                .ok_or(ServerError::Protocol)
        };
        let addresses: Vec<String> = items("addr")?
            .iter()
            .filter_map(Value::as_str)
            .filter(|a| valid_address(a))
            .take(8)
            .map(str::to_owned)
            .collect();
        let pins: Vec<[u8; 32]> = items("pins")?
            .iter()
            .filter_map(|p| p.as_bytes()?.try_into().ok())
            .take(4)
            .collect();
        Ok(Info {
            init: flag("init")?,
            version: r.get("ver").and_then(Value::as_str).ok_or(bad)?.to_owned(),
            open: if flag("open")? {
                Some(OpenInfo {
                    slots: uint("slots")?,
                    target: uint("target")?,
                    reserved: uint("res")?,
                    room: flag("room")?,
                })
            } else {
                None
            },
            addresses,
            pins,
        })
    }

    /// Takes over addresses and certificate pins the server has named inside the tunnel. An
    /// empty list is ignored: it would lose the way to the server.
    pub fn follow(&self, info: &Info) -> Server {
        let mut server = lock(&self.server);
        if !info.addresses.is_empty() {
            server.addresses.clone_from(&info.addresses);
        }
        server.pins.clone_from(&info.pins);
        server.clone()
    }

    /// The entry block (crypto §6.9.2), if a vault is on the server.
    pub fn entry(&self) -> ServerResult<Option<Vec<u8>>> {
        match self.request("entry", vec![])?.get("entry") {
            Some(Value::Null) => Ok(None),
            Some(Value::Bytes(b)) if b.len() == ENTRY_LEN => Ok(Some(b.clone())),
            _ => Err(ServerError::Protocol),
        }
    }

    /// Takes over a server vault that is still empty. `NotAllowed`: there is a vault.
    pub fn claim(&self, key: LinkKey) -> ServerResult<()> {
        // the proof names the session, so it must not be repeated in another one
        let mut slot = lock(&self.session);
        let mut s = self.handshake(None)?;
        let req = Value::map([
            ("op", Value::text("claim")),
            ("key", Value::bytes(&*key.access_key())),
            ("mac", Value::bytes(&key.proof(s.channel.hash()))),
        ]);
        let plain = cbor::encode(&req).map_err(|_| ServerError::Protocol)?;
        let answer = self
            .exchange(&mut s, &plain)?
            .ok_or(ServerError::Protocol)?;
        fields(answer)?;
        *slot = Some(s);
        *lock(&self.link_key) = Some(key);
        Ok(())
    }

    /// Versions of `n` slots from `from` on.
    pub fn stat(&self, from: u64, n: u64) -> ServerResult<Vec<[u8; 16]>> {
        let r = self.request(
            "stat",
            vec![("from", Value::Uint(from)), ("n", Value::Uint(n))],
        )?;
        let list = r
            .get("v")
            .and_then(Value::as_array)
            .filter(|l| l.len() as u64 == n)
            .ok_or(ServerError::Protocol)?;
        list.iter().map(|v| version(Some(v))).collect()
    }

    /// Content and version of a slot; of slots 0 and 1 only the header region.
    pub fn read(&self, slot: u64) -> ServerResult<(Vec<u8>, [u8; 16])> {
        let r = self.request("read", vec![("slot", Value::Uint(slot))])?;
        let v = version(r.get("v"))?;
        match r {
            Value::Map(m) => m
                .into_iter()
                .find_map(|(k, v)| match v {
                    Value::Bytes(b) if k.as_str() == Some("data") => Some(b),
                    _ => None,
                })
                .filter(|b| b.len() == region(slot))
                .map(|b| (b, v))
                .ok_or(ServerError::Protocol),
            _ => Err(ServerError::Protocol),
        }
    }

    pub fn write(&self, slot: u64, expected: &[u8; 16], data: Vec<u8>) -> ServerResult<[u8; 16]> {
        self.write_with(slot, expected, data, HeaderExtra::default())
    }

    /// Writes a header slot together with the entry block and the access key.
    pub fn write_with(
        &self,
        slot: u64,
        expected: &[u8; 16],
        data: Vec<u8>,
        extra: HeaderExtra,
    ) -> ServerResult<[u8; 16]> {
        if data.len() != region(slot) {
            return Err(ServerError::NotAllowed);
        }
        let mut args = vec![
            ("slot", Value::Uint(slot)),
            ("exp", Value::bytes(expected)),
            ("data", Value::Bytes(data)),
        ];
        if let Some(entry) = extra.entry {
            args.push(("entry", Value::Bytes(entry)));
        }
        if let Some(access) = extra.access {
            args.push(("access", Value::bytes(&access)));
        }
        version(self.request("write", args)?.get("v"))
    }

    /// Overwrites a slot with random bytes on the server.
    pub fn scrub(&self, slot: u64, expected: &[u8; 16]) -> ServerResult<[u8; 16]> {
        let args = vec![("slot", Value::Uint(slot)), ("exp", Value::bytes(expected))];
        version(self.request("scrub", args)?.get("v"))
    }

    /// Asks for a larger container; returns the size it grows to. `info` tells when it is there.
    pub fn grow(&self, slots: u64) -> ServerResult<u64> {
        self.request("grow", vec![("slots", Value::Uint(slots))])?
            .get("target")
            .and_then(Value::as_u64)
            .ok_or(ServerError::Protocol)
    }

    pub fn report(&self, r: &Report) -> ServerResult<()> {
        let args = vec![
            ("used", Value::Uint(r.used)),
            ("model", Value::text(&r.model)),
            ("app", Value::text(&r.app)),
            ("name", r.name.as_deref().map_or(Value::Null, Value::text)),
        ];
        self.request("report", args).map(drop)
    }

    /// Fingerprints of the vault's devices; true marks this one.
    pub fn devices(&self) -> ServerResult<Vec<([u8; 32], bool)>> {
        let r = self.request("devices", vec![])?;
        let list = r
            .get("d")
            .and_then(Value::as_array)
            .ok_or(ServerError::Protocol)?;
        list.iter()
            .map(|d| {
                let fp = d.get("fp")?.as_bytes()?.try_into().ok()?;
                Some((fp, d.get("me") == Some(&Value::Bool(true))))
            })
            .collect::<Option<_>>()
            .ok_or(ServerError::Protocol)
    }

    /// A token that lets one more device into this vault, and until when (server time, ms).
    pub fn invite(&self) -> ServerResult<([u8; 32], u64)> {
        let r = self.request("invite", vec![])?;
        let expires = r.get("exp").and_then(Value::as_u64);
        Ok((
            r.get("tok")
                .and_then(Value::as_bytes)
                .and_then(|b| b.try_into().ok())
                .ok_or(ServerError::Protocol)?,
            expires.ok_or(ServerError::Protocol)?,
        ))
    }

    pub fn cancel_invite(&self) -> ServerResult<()> {
        self.request("invite", vec![("cancel", Value::Bool(true))])
            .map(drop)
    }

    /// Gives the vault up for every device of it (crypto §7.1).
    pub fn purge(&self, order: &[u8]) -> ServerResult<()> {
        match self.request("purge", vec![("order", Value::bytes(order))]) {
            // done already, only the answer was lost
            Err(ServerError::Locked) if self.purge_order()?.as_deref() == Some(order) => Ok(()),
            r => r.map(drop),
        }
    }

    /// The purge order waiting for this device. Needs no link key: a purge ends it.
    pub fn purge_order(&self) -> ServerResult<Option<Vec<u8>>> {
        let _slot = lock(&self.session);
        let mut s = self.handshake(None)?;
        let req = Value::map([("op", Value::text("info"))]);
        let plain = cbor::encode(&req).map_err(|_| ServerError::Protocol)?;
        let answer = self
            .exchange(&mut s, &plain)?
            .ok_or(ServerError::Protocol)?;
        let order = fields(answer)?
            .get("purge")
            .and_then(Value::as_bytes)
            .map(<[u8]>::to_vec);
        Ok(order)
    }

    /// Takes this device off the server's list. Works with any link key.
    pub fn leave(&self) -> ServerResult<()> {
        self.set_link_key(None);
        self.request("leave", vec![])?;
        *lock(&self.session) = None;
        Ok(())
    }

    /// Ends the session, so the server counts the sync as finished.
    pub fn close(&self) {
        let mut slot = lock(&self.session);
        if let Some(mut s) = slot.take() {
            if let Ok(plain) = cbor::encode(&Value::map([("op", Value::text("close"))])) {
                let _ = self.exchange(&mut s, &plain);
            }
        }
    }
}

fn region(slot: u64) -> usize {
    match slot {
        0 | 1 => super::HEADER_REGION,
        _ => SLOT,
    }
}

/// The `ok` part of an answer, or the error it names (API §7.5).
fn fields(answer: Value) -> ServerResult<Value> {
    if let Some(code) = answer.get("err").and_then(Value::as_u64) {
        return Err(match code {
            3 => ServerError::Stale(version(answer.get("v"))?),
            2 | 4 => ServerError::NotAllowed,
            5 => ServerError::NoSpace,
            6 => ServerError::Failed,
            7 => ServerError::Locked,
            _ => ServerError::Protocol,
        });
    }
    match answer {
        Value::Map(m) => m
            .into_iter()
            .find(|(k, _)| k.as_str() == Some("ok"))
            .map(|(_, v)| v)
            .ok_or(ServerError::Protocol),
        _ => Err(ServerError::Protocol),
    }
}

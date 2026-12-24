//! Per-device link state `local/link.zes` (sync.md §2): deterministic CBOR with a MAC under a
//! per-device keychain key, bound to `device_id` (crypto §6.8.3).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{ErrorKind, Write};
use std::path::PathBuf;
use std::sync::RwLock;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::cbor::{self, Value};
use crate::error::{Error, Result};
use crate::kdf::{hkdf32, labels};
use crate::link::merge::Hist;
use crate::store::Store;

const VERSION: u64 = 1;
const MAGIC: &[u8; 4] = b"ZELS";
const FILE_VERSION: u16 = 1;
const MAC_LEN: usize = 32;

/// Per-device key from the platform keychain; without it the link state reads as off.
static DEVICE_KEY: RwLock<Option<Zeroizing<[u8; 32]>>> = RwLock::new(None);

/// Hands the per-device keychain key to the core (crypto §6.8.3). Call before any Link use.
pub fn set_device_key(key: [u8; 32]) {
    *DEVICE_KEY
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Zeroizing::new(key));
}

fn device_key() -> Option<Zeroizing<[u8; 32]>> {
    DEVICE_KEY
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

fn state_mac(device_key: &[u8; 32], device_id: &[u8; 16], body: &[u8]) -> Hmac<Sha256> {
    let key = hkdf32(device_key, device_id, labels::LINK_STATE);
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&*key).expect("HMAC accepts any key length");
    m.update(body);
    m
}

/// `"ZELS" || u16_be(1) || cbor || HMAC(state_key, …)` (crypto §6.8.3).
pub fn seal(device_key: &[u8; 32], device_id: &[u8; 16], cbor: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + cbor.len() + MAC_LEN);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&FILE_VERSION.to_be_bytes());
    out.extend_from_slice(cbor);
    let tag = state_mac(device_key, device_id, &out)
        .finalize()
        .into_bytes();
    out.extend_from_slice(&tag);
    out
}

/// The CBOR of a sealed state, if its MAC verifies for this key and device id.
fn open<'a>(device_key: &[u8; 32], device_id: &[u8; 16], data: &'a [u8]) -> Option<&'a [u8]> {
    if data.len() < 6 + MAC_LEN || &data[..4] != MAGIC || data[4..6] != FILE_VERSION.to_be_bytes() {
        return None;
    }
    let (body, tag) = data.split_at(data.len() - MAC_LEN);
    state_mac(device_key, device_id, body)
        .verify_slice(tag)
        .ok()?;
    Some(&body[6..])
}

/// `local/device.id` without creating it.
fn stored_device_id(store: &Store) -> Option<[u8; 16]> {
    std::fs::read(store.local_dir().join("device.id"))
        .ok()?
        .try_into()
        .ok()
}

/// Why a device paused syncing (sync.md §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pause {
    Unavailable = 1,
    AccountChanged = 2,
    QuotaExceeded = 3,
    DataMissing = 4,
    Replaced = 5,
    EndedElsewhere = 6,
    Busy = 7,
    /// Own server: the link key is another one; the open main vault finds the new one.
    KeyChanged = 8,
    /// Own server: this device was removed there.
    Revoked = 9,
    /// No room on this device for what the storage holds.
    DeviceFull = 10,
}

impl Pause {
    fn from_u64(v: u64) -> Option<Self> {
        Some(match v {
            1 => Self::Unavailable,
            2 => Self::AccountChanged,
            3 => Self::QuotaExceeded,
            4 => Self::DataMissing,
            5 => Self::Replaced,
            6 => Self::EndedElsewhere,
            7 => Self::Busy,
            8 => Self::KeyChanged,
            9 => Self::Revoked,
            10 => Self::DeviceFull,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Off,
    Active,
    Paused(Pause),
    /// Joined from the remote header; the first pass with an open vault makes it active.
    Joining,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkState {
    pub status: Status,
    pub account: [u8; 32],
    pub vault_id: [u8; 16],
    pub base_header: Option<Vec<u8>>,
    pub base: BTreeSet<[u8; 16]>,
    pub delq: BTreeSet<[u8; 16]>,
    pub miss: BTreeMap<[u8; 16], u64>,
    pub cand: Option<Vec<u8>>,
    pub hist: Hist,
    pub last: u64,
    /// Checks purge orders while the vault is locked (crypto §7.1).
    pub purge: Option<[u8; 32]>,
}

fn ids(v: &BTreeSet<[u8; 16]>) -> Value {
    Value::Array(v.iter().map(|id| Value::bytes(id)).collect())
}

fn id16(v: &Value) -> Result<[u8; 16]> {
    v.as_bytes()
        .and_then(|b| b.try_into().ok())
        .ok_or(Error::Cbor)
}

fn id_set(v: Option<&Value>) -> Result<BTreeSet<[u8; 16]>> {
    match v {
        None => Ok(BTreeSet::new()),
        Some(v) => v.as_array().ok_or(Error::Cbor)?.iter().map(id16).collect(),
    }
}

fn opt_bytes(v: Option<&Value>) -> Result<Option<Vec<u8>>> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(v) => Ok(Some(v.as_bytes().ok_or(Error::Cbor)?.to_vec())),
    }
}

impl LinkState {
    pub fn new(status: Status, account: [u8; 32], vault_id: [u8; 16]) -> Self {
        Self {
            status,
            account,
            vault_id,
            base_header: None,
            base: BTreeSet::new(),
            delq: BTreeSet::new(),
            miss: BTreeMap::new(),
            cand: None,
            hist: Hist::new(),
            last: 0,
            purge: None,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let (status, reason) = match self.status {
            Status::Off => (0, 0),
            Status::Active => (1, 0),
            Status::Paused(p) => (2, p as u64),
            Status::Joining => (3, 0),
        };
        let opt = |b: &Option<Vec<u8>>| b.as_deref().map_or(Value::Null, Value::bytes);
        let miss = self
            .miss
            .iter()
            .map(|(id, at)| (Value::bytes(id), Value::Uint(*at)))
            .collect();
        let hist = self
            .hist
            .iter()
            .map(|(u, list)| {
                (
                    Value::Uint(u64::from(*u)),
                    Value::Array(list.iter().map(|v| Value::bytes(v)).collect()),
                )
            })
            .collect();
        let mut map = vec![
            ("v", Value::Uint(VERSION)),
            ("status", Value::Uint(status)),
            ("reason", Value::Uint(reason)),
            ("account", Value::bytes(&self.account)),
            ("vid", Value::bytes(&self.vault_id)),
            ("bh", opt(&self.base_header)),
            ("base", ids(&self.base)),
            ("delq", ids(&self.delq)),
            ("miss", Value::Map(miss)),
            ("cand", opt(&self.cand)),
            ("hist", Value::Map(hist)),
            ("last", Value::Uint(self.last)),
        ];
        if let Some(pk) = &self.purge {
            map.push(("purge", Value::bytes(pk)));
        }
        let map = map.into_iter().map(|(k, v)| (Value::text(k), v)).collect();
        cbor::encode(&Value::Map(map))
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let v = cbor::decode(data)?;
        let get = |k: &str| v.get(k).ok_or(Error::Cbor);
        if get("v")?.as_u64() != Some(VERSION) {
            return Err(Error::Cbor);
        }
        let reason = get("reason")?.as_u64().ok_or(Error::Cbor)?;
        let status = match get("status")?.as_u64().ok_or(Error::Cbor)? {
            0 => Status::Off,
            1 => Status::Active,
            2 => Status::Paused(Pause::from_u64(reason).ok_or(Error::Cbor)?),
            3 => Status::Joining,
            _ => return Err(Error::Cbor),
        };
        let mut miss = BTreeMap::new();
        if let Some(m) = v.get("miss") {
            for (k, at) in m.as_map().ok_or(Error::Cbor)? {
                miss.insert(id16(k)?, at.as_u64().ok_or(Error::Cbor)?);
            }
        }
        let mut hist = Hist::new();
        if let Some(h) = v.get("hist") {
            for (k, list) in h.as_map().ok_or(Error::Cbor)? {
                let u = u8::try_from(k.as_u64().ok_or(Error::Cbor)?).map_err(|_| Error::Cbor)?;
                let list = list
                    .as_array()
                    .ok_or(Error::Cbor)?
                    .iter()
                    .map(|b| b.as_bytes().map(<[u8]>::to_vec).ok_or(Error::Cbor))
                    .collect::<Result<Vec<_>>>()?;
                hist.insert(u, list);
            }
        }
        Ok(Self {
            status,
            purge: match v.get("purge") {
                None => None,
                Some(x) => Some(
                    x.as_bytes()
                        .and_then(|b| b.try_into().ok())
                        .ok_or(Error::Cbor)?,
                ),
            },
            account: get("account")?
                .as_bytes()
                .and_then(|b| b.try_into().ok())
                .ok_or(Error::Cbor)?,
            vault_id: id16(get("vid")?)?,
            base_header: opt_bytes(v.get("bh"))?,
            base: id_set(v.get("base"))?,
            delq: id_set(v.get("delq"))?,
            miss,
            cand: opt_bytes(v.get("cand"))?,
            hist,
            last: v.get("last").and_then(Value::as_u64).unwrap_or(0),
        })
    }
}

pub(crate) fn path(store: &Store) -> PathBuf {
    store.local_dir().join("link.zes")
}

pub(crate) fn staging(store: &Store) -> PathBuf {
    store.local_dir().join("link-staging")
}

/// `None` if Link was never set up here, the file does not verify for this device or the
/// device key is missing (sync.md §2: Link off).
pub fn read(store: &Store) -> Option<LinkState> {
    read_with(store, device_key().as_deref())
}

fn read_with(store: &Store, key: Option<&[u8; 32]>) -> Option<LinkState> {
    let data = std::fs::read(path(store)).ok()?;
    let cbor = open(key?, &stored_device_id(store)?, &data)?;
    LinkState::decode(cbor).ok()
}

/// Seals under the device key and the current `device_id`; fails with `LinkOff` without a key.
pub fn write(store: &Store, s: &LinkState) -> Result<()> {
    let key = device_key().ok_or(Error::LinkOff)?;
    let device = crate::local::device_id(store)?;
    let data = seal(&key, &device, &s.encode()?);
    std::fs::create_dir_all(store.local_dir()).map_err(|_| Error::Io)?;
    store.write_atomic(&path(store), |f| f.write_all(&data).map_err(|_| Error::Io))
}

pub fn remove(store: &Store) -> Result<()> {
    match std::fs::remove_file(path(store)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(_) => Err(Error::Io),
    }
}

/// Serializes read-modify-write of `link.zes` within the process.
pub(crate) static FILE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) fn file_lock() -> std::sync::MutexGuard<'static, ()> {
    FILE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Adds object ids to the delete queue if Link is set up (sync.md §6.3). Best effort: a
/// failed write leaves the objects to the heal rules, which never resurrect a deletion of
/// the owning vault.
pub(crate) fn enqueue(store: &Store, ids: impl IntoIterator<Item = [u8; 16]>) {
    let _g = file_lock();
    if let Some(mut s) = read(store) {
        if s.status != Status::Off {
            s.delq.extend(ids);
            let _ = write(store, &s);
        }
    }
}

/// True while Link is set up on this device (active, paused or joining).
pub fn is_on(store: &Store) -> bool {
    read(store).is_some_and(|s| s.status != Status::Off)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_state_round_trip() {
        let mut s = LinkState::new(Status::Paused(Pause::DataMissing), [1; 32], [2; 16]);
        s.base_header = Some(vec![5; 1299]);
        s.base.insert([3; 16]);
        s.delq.insert([4; 16]);
        s.miss.insert([5; 16], 77);
        s.hist.insert(0, vec![vec![1; 184], vec![2; 184]]);
        s.last = 9;
        let back = LinkState::decode(&s.encode().unwrap()).unwrap();
        assert_eq!(back, s);
        let off = LinkState::new(Status::Off, [0; 32], [0; 16]);
        assert_eq!(LinkState::decode(&off.encode().unwrap()).unwrap(), off);
        assert!(LinkState::decode(b"junk").is_err());
    }

    #[test]
    fn state_only_counts_with_its_device_key_and_id() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        // Shared by the whole process: the same key as in the other tests, which run beside this.
        let key = [0x42u8; 32];
        set_device_key(key);
        let s = LinkState::new(Status::Active, [1; 32], [2; 16]);
        write(&store, &s).unwrap();
        assert_eq!(read_with(&store, Some(&key)), Some(s.clone()));
        // Another device key, no key, a swapped device id, a plain or tampered file: off.
        assert_eq!(read_with(&store, Some(&[8; 32])), None);
        assert_eq!(read_with(&store, None), None);
        let id = store.local_dir().join("device.id");
        let original = std::fs::read(&id).unwrap();
        std::fs::write(&id, [0x5a; 16]).unwrap();
        assert_eq!(read_with(&store, Some(&key)), None);
        std::fs::write(&id, &original).unwrap();
        let sealed = std::fs::read(path(&store)).unwrap();
        std::fs::write(path(&store), s.encode().unwrap()).unwrap();
        assert_eq!(read_with(&store, Some(&key)), None);
        let mut flipped = sealed.clone();
        flipped[10] ^= 1;
        std::fs::write(path(&store), &flipped).unwrap();
        assert_eq!(read_with(&store, Some(&key)), None);
        std::fs::write(path(&store), &sealed).unwrap();
        assert_eq!(read_with(&store, Some(&key)), Some(s));
    }
}

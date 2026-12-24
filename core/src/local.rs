//! Device-local state (vault-format §6): device id and the encrypted index cache.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Write};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::XChaCha20Poly1305;
use sha2::{Digest, Sha256};

use crate::cbor::{self, Value};
use crate::error::{Error, Result};
use crate::journal::{Chains, DeviceId, State};
use crate::kdf::{hkdf32, labels};
use crate::keys::VaultKey;
use crate::object::{open_object, ObjectKind};
use crate::rng::{self, OsRandom, RandomSource};
use crate::store::Store;
use crate::stream::CHUNK_SIZE;

/// Plaintext size of the smallest state file; larger states are padded to a power of two.
const MIN_PLAINTEXT: usize = 4096;
/// File size of a minimal state: object header, one chunk of `MIN_PLAINTEXT`, tag.
pub(crate) const MIN_STATE_FILE: usize = 111 + MIN_PLAINTEXT + 16;

/// Reads `local/device.id`, creating it with 16 random bytes on first use.
pub fn device_id(store: &Store) -> Result<DeviceId> {
    let path = store.local_dir().join("device.id");
    match std::fs::read(&path) {
        Ok(b) => return b.try_into().map_err(|_| Error::Corrupt),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(Error::Io),
    }
    let id = rng::array::<16>(&mut OsRandom)?;
    store.write_atomic(&path, |f| f.write_all(&id).map_err(|_| Error::Io))?;
    Ok(id)
}

/// Draws a new device id (sync.md §9: the old one is used by another device).
pub(crate) fn rotate_device_id(store: &Store) -> Result<DeviceId> {
    let path = store.local_dir().join("device.id");
    let id = rng::array::<16>(&mut OsRandom)?;
    store.write_atomic(&path, |f| f.write_all(&id).map_err(|_| Error::Io))?;
    Ok(id)
}

/// Cached index plus the bookkeeping for rollback detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalState {
    /// Highest segment `seq` seen per device.
    pub hw: BTreeMap<DeviceId, u64>,
    /// Highest Lamport timestamp seen.
    pub lamport: u64,
    /// Hash over the segment hashes the cache was built from.
    pub journal_hash: [u8; 32],
    pub index: State,
    /// Whether a duress password is set; lives only inside the encrypted state.
    pub duress_enabled: bool,
    /// Pool objects that do not open with this vault's key (cache, vault-format §6.1).
    pub foreign: BTreeSet<[u8; 16]>,
    /// Sub vaults only: restores the free-slot filler on deletion (crypto §6.7.1). Not a cache.
    pub free_seed: Option<[u8; 32]>,
}

/// SHA-256 over the file hashes of all segments with `seq <= hw[device]`,
/// ordered by device id, then `seq`.
fn journal_hash(chains: &Chains, hw: &BTreeMap<DeviceId, u64>) -> [u8; 32] {
    let mut h = Sha256::new();
    for (device, chain) in chains {
        if let Some(&top) = hw.get(device) {
            for seg in chain.iter().filter(|s| s.seq <= top) {
                h.update(seg.hash);
            }
        }
    }
    h.finalize().into()
}

impl LocalState {
    /// State for a vault without any segments.
    pub fn empty() -> Self {
        Self::build(&Chains::new(), State::new())
    }

    /// Records the current chains together with the `index` folded from them.
    pub fn build(chains: &Chains, index: State) -> Self {
        let hw: BTreeMap<_, _> = chains
            .iter()
            .filter_map(|(d, c)| c.last().map(|s| (*d, s.seq)))
            .collect();
        Self {
            journal_hash: journal_hash(chains, &hw),
            lamport: index.max_t(),
            hw,
            index,
            duress_enabled: false,
            foreign: BTreeSet::new(),
            free_seed: None,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let hw = self
            .hw
            .iter()
            .map(|(d, s)| (Value::bytes(d), Value::Uint(*s)))
            .collect();
        let mut map = vec![
            (Value::text("hw"), Value::Map(hw)),
            (Value::text("lamport"), Value::Uint(self.lamport)),
            (
                Value::text("journal_hash"),
                Value::bytes(&self.journal_hash),
            ),
        ];
        // Omitted when empty: a sub vault state carries no index (vault-format §6.1).
        if self.index != State::new() {
            map.push((Value::text("index"), self.index.to_value()));
        }
        // Omitted when false, so states without duress keep their previous encoding.
        if self.duress_enabled {
            map.push((Value::text("duress_enabled"), Value::Bool(true)));
        }
        if let Some(seed) = &self.free_seed {
            map.push((Value::text("free_seed"), Value::bytes(seed)));
        }
        if !self.foreign.is_empty() {
            let ids = self.foreign.iter().map(|id| Value::bytes(id)).collect();
            map.push((Value::text("foreign"), Value::Array(ids)));
        }
        cbor::encode(&Value::Map(map))
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let v = cbor::decode(data)?;
        let get = |k: &str| v.get(k).ok_or(Error::Cbor);
        let mut hw = BTreeMap::new();
        for (k, s) in get("hw")?.as_map().ok_or(Error::Cbor)? {
            let d: DeviceId = k
                .as_bytes()
                .and_then(|b| b.try_into().ok())
                .ok_or(Error::Cbor)?;
            hw.insert(d, s.as_u64().ok_or(Error::Cbor)?);
        }
        Ok(Self {
            hw,
            lamport: get("lamport")?.as_u64().ok_or(Error::Cbor)?,
            journal_hash: get("journal_hash")?
                .as_bytes()
                .and_then(|b| b.try_into().ok())
                .ok_or(Error::Cbor)?,
            index: match v.get("index") {
                None => State::new(),
                Some(x) => State::from_value(x)?,
            },
            duress_enabled: match v.get("duress_enabled") {
                None => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => return Err(Error::Cbor),
            },
            foreign: match v.get("foreign") {
                None => BTreeSet::new(),
                Some(a) => a
                    .as_array()
                    .ok_or(Error::Cbor)?
                    .iter()
                    .map(|x| {
                        x.as_bytes()
                            .and_then(|b| b.try_into().ok())
                            .ok_or(Error::Cbor)
                    })
                    .collect::<Result<_>>()?,
            },
            free_seed: match v.get("free_seed") {
                None => None,
                Some(x) => Some(
                    x.as_bytes()
                        .and_then(|b| b.try_into().ok())
                        .ok_or(Error::Cbor)?,
                ),
            },
        })
    }
}

/// `0x00 ‖ u32_be(len) ‖ CBOR ‖ zeros`, padded to `max(4096, next power of two)`
/// (vault-format §6.1). The leading zero byte never starts a CBOR map, which tells it apart
/// from a v1 state.
#[cfg(test)]
fn pad(cbor: &[u8]) -> Vec<u8> {
    pad_to(
        cbor,
        (cbor.len() + 5).next_power_of_two().max(MIN_PLAINTEXT),
    )
}

fn pad_to(cbor: &[u8], size: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(size);
    out.push(0);
    out.extend_from_slice(&(cbor.len() as u32).to_be_bytes());
    out.extend_from_slice(cbor);
    out.resize(size, 0);
    out
}

/// Inverse of `pad`; also accepts the unpadded CBOR of a v1 `state.zeo` (starts with a map).
fn unpad(data: &[u8]) -> Result<&[u8]> {
    match data.first() {
        Some(0) => {}
        Some(_) => return Ok(data),
        None => return Err(Error::Cbor),
    }
    let len = data
        .get(1..5)
        .map(|b| u32::from_be_bytes(b.try_into().expect("4 bytes")) as usize)
        .ok_or(Error::Cbor)?;
    let rest = &data[5..];
    if len > rest.len() || rest[len..].iter().any(|b| *b != 0) {
        return Err(Error::Cbor);
    }
    Ok(&rest[..len])
}

/// Writes `local/state-<slot>.zeo` as an encrypted, padded blob object.
pub fn write_local_state(
    store: &Store,
    vk: &VaultKey,
    vault_id: [u8; 16],
    slot: u8,
    state: &LocalState,
) -> Result<()> {
    write_local_state_with(store, vk, vault_id, slot, state, &mut OsRandom)
}

/// Nonce and tag of a sealed state file.
const SEALED_OVERHEAD: usize = 24 + 16;

/// Size of the object file that held `n` bytes of plaintext before 2026.12.4; sealed state
/// files keep these sizes, so the size classes stay as they were.
fn object_len(n: usize) -> usize {
    111 + n + 16 * n.div_ceil(CHUNK_SIZE).max(1)
}

fn state_cipher(vk: &VaultKey, vault_id: &[u8; 16]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new((&*hkdf32(vk.as_bytes(), vault_id, labels::LOCAL_STATE)).into())
}

fn state_aad(slot: u8) -> Vec<u8> {
    [labels::LOCAL_STATE, &[slot]].concat()
}

/// Random draw order: nonce (24).
///
/// The file is `nonce ‖ XChaCha20-Poly1305(state key, padded state)` (vault-format §6.1, since
/// 2026.12.4): nothing in it is readable without `vk`, so a taken slot looks like a free one,
/// whose file is random bytes of the same size (security review 2026-12-21, I1). Before, it was
/// an object with its magic and vault id in clear.
pub fn write_local_state_with(
    store: &Store,
    vk: &VaultKey,
    vault_id: [u8; 16],
    slot: u8,
    state: &LocalState,
    rng: &mut impl RandomSource,
) -> Result<()> {
    let cbor = state.encode()?;
    let class = (cbor.len() + 5).next_power_of_two().max(MIN_PLAINTEXT);
    let plain = zeroize::Zeroizing::new(pad_to(&cbor, object_len(class) - SEALED_OVERHEAD));
    let nonce = rng::array::<24>(rng)?;
    let payload = Payload {
        msg: &plain,
        aad: &state_aad(slot),
    };
    let sealed = state_cipher(vk, &vault_id)
        .encrypt((&nonce).into(), payload)
        .map_err(|_| Error::Crypto)?;
    let file = [&nonce[..], &sealed].concat();
    store.write_atomic(&store.state_path(slot), |f| {
        f.write_all(&file).map_err(|_| Error::Io)
    })?;
    rewrite_others(store, slot)
}

/// Overwrites `local/state-<slot>.zeo` with random bytes of the minimal state size.
pub(crate) fn write_random_state(store: &Store, slot: u8) -> Result<()> {
    let mut junk = vec![0u8; MIN_STATE_FILE];
    rng::fill(&mut junk)?;
    store.write_atomic(&store.state_path(slot), |f| {
        f.write_all(&junk).map_err(|_| Error::Io)
    })?;
    rewrite_others(store, slot)
}

/// Rewrites every state file except `slot` with its own bytes (a missing one as random), so
/// all eight share the change time (vault-format §6.1).
fn rewrite_others(store: &Store, slot: u8) -> Result<()> {
    for n in (0..crate::header::SLOT_COUNT as u8).filter(|n| *n != slot) {
        let path = store.state_path(n);
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut junk = vec![0u8; MIN_STATE_FILE];
                rng::fill(&mut junk)?;
                junk
            }
            Err(_) => return Err(Error::Io),
        };
        store.write_atomic(&path, |f| f.write_all(&bytes).map_err(|_| Error::Io))?;
    }
    Ok(())
}

/// v1 → v2 (vault-format §3.3): renames `state.zeo` to slot 0 and creates every missing
/// state file with random content, so all eight always exist.
pub(crate) fn ensure_state_files(store: &Store) -> Result<()> {
    let legacy = store.legacy_state_path();
    let first = store.state_path(0);
    if legacy.exists() && !first.exists() {
        store.move_file(&legacy, &first)?;
    } else if legacy.exists() {
        std::fs::remove_file(&legacy).map_err(|_| Error::Io)?;
    }
    for slot in 0..crate::header::SLOT_COUNT as u8 {
        if !store.state_path(slot).exists() {
            write_random_state(store, slot)?;
        }
    }
    Ok(())
}

/// Returns `None` if there is no cache; a cache that fails to open or parse is an
/// error and the caller rebuilds from the journal.
pub fn read_local_state(
    store: &Store,
    vk: &VaultKey,
    vault_id: [u8; 16],
    slot: u8,
) -> Result<Option<LocalState>> {
    let file = match std::fs::read(store.state_path(slot)) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::Io),
    };
    if let Some((nonce, sealed)) = file.split_first_chunk::<24>() {
        let payload = Payload {
            msg: sealed,
            aad: &state_aad(slot),
        };
        if let Ok(plain) = state_cipher(vk, &vault_id).decrypt(nonce.into(), payload) {
            let plain = zeroize::Zeroizing::new(plain);
            return LocalState::decode(unpad(&plain)?).map(Some);
        }
    }
    // Written as an object before 2026.12.4; the next write seals it.
    let mut r = open_object(Cursor::new(&file[..]), vk, vault_id, None)?;
    if r.kind() != ObjectKind::Blob {
        return Err(Error::ObjectFormat);
    }
    let data = r.read_all()?;
    LocalState::decode(unpad(&data)?).map(Some)
}

/// Fails if a known device has fewer segments than recorded or if the segments up
/// to the recorded high-water marks differ from what the cache was built from.
pub fn check_rollback(local: &LocalState, chains: &Chains) -> Result<()> {
    for (device, &top) in &local.hw {
        let len = chains.get(device).map_or(0, |c| c.len() as u64);
        if len <= top {
            return Err(Error::RollbackDetected);
        }
    }
    if journal_hash(chains, &local.hw) != local.journal_hash {
        return Err(Error::RollbackDetected);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::test_util::*;
    use crate::journal::{read_all_chains, write_segment_with};
    use std::fs;

    fn built(s: &Store) -> (LocalState, Chains) {
        let chains = read_all_chains(s, &vk(), VID).unwrap();
        let index = State::fold(chains.values().flatten());
        (LocalState::build(&chains, index), chains)
    }

    #[test]
    fn device_id_is_created_once() {
        let (_d, s) = store();
        let a = device_id(&s).unwrap();
        assert_ne!(a, [0; 16]);
        assert_eq!(device_id(&s).unwrap(), a);
        fs::write(s.local_dir().join("device.id"), b"short").unwrap();
        assert_eq!(device_id(&s), Err(Error::Corrupt));
    }

    #[test]
    fn local_state_round_trip() {
        let (_d, s) = store();
        assert_eq!(read_local_state(&s, &vk(), VID, 0).unwrap(), None);
        write_chain(&s, 1, 2);
        write_chain(&s, 2, 1);
        let (ls, _) = built(&s);
        assert_eq!(ls.hw, BTreeMap::from([([1; 16], 1), ([2; 16], 0)]));
        assert_eq!(ls.lamport, 2);
        write_local_state_with(&s, &vk(), VID, 0, &ls, &mut Counter(3)).unwrap();
        assert_eq!(
            read_local_state(&s, &vk(), VID, 0).unwrap(),
            Some(ls.clone())
        );
        assert_eq!(LocalState::decode(&ls.encode().unwrap()).unwrap(), ls);
        // Another key or vault cannot read it.
        assert!(read_local_state(&s, &crate::keys::VaultKey::from_bytes([1; 32]), VID, 0).is_err());
        assert!(read_local_state(&s, &vk(), [0; 16], 0).is_err());
        assert_eq!(LocalState::empty().hw.len(), 0);
    }

    #[test]
    fn duress_flag_round_trip_and_default() {
        let mut ls = LocalState::empty();
        let plain = ls.encode().unwrap();
        // Old states carry no key and decode as false.
        assert!(!LocalState::decode(&plain).unwrap().duress_enabled);
        ls.duress_enabled = true;
        let enc = ls.encode().unwrap();
        assert_ne!(enc, plain);
        assert_eq!(LocalState::decode(&enc).unwrap(), ls);
        // A non-boolean value is rejected.
        let mut v = cbor::decode(&plain).unwrap();
        if let Value::Map(m) = &mut v {
            m.push((Value::text("duress_enabled"), Value::Uint(1)));
        }
        assert_eq!(
            LocalState::decode(&cbor::encode(&v).unwrap()),
            Err(Error::Cbor)
        );
    }

    #[test]
    fn padding_size_classes_and_legacy_states() {
        assert_eq!(pad(&[0xa0]).len(), 4096);
        assert_eq!(pad(&[1u8; 4091]).len(), 4096);
        assert_eq!(pad(&[1u8; 4092]).len(), 8192);
        let mut ls = LocalState::empty();
        ls.foreign = BTreeSet::from([[3; 16], [9; 16]]);
        ls.free_seed = Some([7; 32]);
        let enc = ls.encode().unwrap();
        assert_eq!(LocalState::decode(unpad(&pad(&enc)).unwrap()).unwrap(), ls);
        // v1 states are unpadded CBOR (a map, never a 0 byte first).
        assert_eq!(unpad(&enc).unwrap(), &enc[..]);
        let mut bad = pad(&enc);
        *bad.last_mut().unwrap() = 1;
        assert_eq!(unpad(&bad), Err(Error::Cbor));
        let mut long = pad(&enc);
        long[1..5].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(unpad(&long), Err(Error::Cbor));
        // A large state keeps its marker byte.
        let big = vec![0xa0; 20 << 20];
        assert_eq!(unpad(&pad(&big)).unwrap(), &big[..]);
    }

    /// Security review 2026-12-21, I1: without the key a taken slot looks like a free one, and a
    /// state written as an object before 2026.12.4 is still read.
    #[test]
    fn a_taken_slot_looks_like_a_free_one() {
        let (_d, s) = store();
        write_local_state(&s, &vk(), VID, 1, &LocalState::empty()).unwrap();
        ensure_state_files(&s).unwrap();
        let taken = fs::read(s.state_path(1)).unwrap();
        let free = fs::read(s.state_path(2)).unwrap();
        assert_eq!(taken.len(), free.len());
        assert!(&taken[..4] != b"ZENO" && !taken.windows(16).any(|w| w == VID));
        assert_eq!(
            read_local_state(&s, &vk(), VID, 1).unwrap(),
            Some(LocalState::empty())
        );
        assert!(
            read_local_state(&s, &vk(), VID, 2).is_err(),
            "bound to its slot"
        );
        fs::copy(s.state_path(1), s.state_path(2)).unwrap();
        assert!(read_local_state(&s, &vk(), VID, 2).is_err());

        let mut old = LocalState::empty();
        old.lamport = 7;
        let mut w = crate::object::write_object_with(
            Vec::new(),
            &vk(),
            VID,
            [4; 16],
            ObjectKind::Blob,
            &mut OsRandom,
        )
        .unwrap();
        w.write_all(&pad(&old.encode().unwrap())).unwrap();
        fs::write(s.state_path(3), w.finish().unwrap()).unwrap();
        assert_eq!(read_local_state(&s, &vk(), VID, 3).unwrap(), Some(old));
    }

    #[test]
    fn state_files_always_exist_with_equal_size() {
        let (_d, s) = store();
        write_local_state(&s, &vk(), VID, 0, &LocalState::empty()).unwrap();
        ensure_state_files(&s).unwrap();
        let sizes: Vec<u64> = (0..8)
            .map(|n| fs::metadata(s.state_path(n)).unwrap().len())
            .collect();
        assert!(
            sizes.iter().all(|n| *n == MIN_STATE_FILE as u64),
            "{sizes:?}"
        );
        assert!(read_local_state(&s, &vk(), VID, 1).is_err());
        assert_eq!(
            read_local_state(&s, &vk(), VID, 0).unwrap(),
            Some(LocalState::empty())
        );
    }

    #[test]
    fn decode_rejects_garbage() {
        assert_eq!(LocalState::decode(&[0xbf, 0xff]), Err(Error::Cbor));
        assert_eq!(LocalState::decode(&[0xa0]), Err(Error::Cbor));
    }

    #[test]
    fn rollback_detection() {
        let (_d, s) = store();
        write_chain(&s, 1, 3);
        write_chain(&s, 2, 2);
        let (ls, chains) = built(&s);
        check_rollback(&ls, &chains).unwrap();

        // New segments and new devices are fine.
        write_chain(&s, 3, 1);
        let mut prev = chains[&[1; 16]][2].hash;
        prev = write_segment_with(
            &s,
            &vk(),
            VID,
            [1; 16],
            3,
            prev,
            vec![del(9, 1)],
            &mut Counter(1),
        )
        .unwrap()
        .0;
        let _ = prev;
        let grown = read_all_chains(&s, &vk(), VID).unwrap();
        check_rollback(&ls, &grown).unwrap();

        // Truncated chain.
        let mut cut = chains.clone();
        cut.get_mut(&[1; 16]).unwrap().pop();
        assert_eq!(check_rollback(&ls, &cut), Err(Error::RollbackDetected));
        // Missing device.
        let mut gone = chains.clone();
        gone.remove(&[2; 16]);
        assert_eq!(check_rollback(&ls, &gone), Err(Error::RollbackDetected));
        // Same length, different content (chain rewritten).
        let mut other = chains.clone();
        other.get_mut(&[2; 16]).unwrap()[1].hash = [0xee; 32];
        assert_eq!(check_rollback(&ls, &other), Err(Error::RollbackDetected));
    }
}

//! Intruder photos (crypto §12): after a failed unlock the app seals one camera frame to a
//! public key. The private key is wrapped with the vault key, so only an unlocked vault can
//! open the photos. Local only, never synced or exported.
//!
//! Key file `local/intruder.zes`: `magic "ZENI" || version u16 || intruder_pk (32) ||
//! nonce (12) || wrapped_sk (48)`.
//! Photo file `local/intruder/<id>.zei`: `header || enc (32) || ct`,
//! `header = magic "ZEIP" || version u16 || vault_id (16)`.

use std::fs;
use std::path::PathBuf;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

use crate::cbor::{self, Value};
use crate::error::{Error, Result};
use crate::kdf::{hkdf32, labels};
use crate::keys::VaultKey;
use crate::rng::{self, RandomSource};
use crate::store::{hex_id, is_lower_hex, Store};

type Kem = X25519HkdfSha256;

const VERSION: u16 = 1;
const KEY_MAGIC: &[u8; 4] = b"ZENI";
const PHOTO_MAGIC: &[u8; 4] = b"ZEIP";
const PK_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const WRAPPED_LEN: usize = 48;
const KEY_FILE_LEN: usize = 4 + 2 + PK_LEN + NONCE_LEN + WRAPPED_LEN;
const PHOTO_HEADER_LEN: usize = 4 + 2 + 16;
const ENC_LEN: usize = 32;
const EXT: &str = ".zei";

/// Sealed photos kept until the next unlock; a new one replaces the oldest.
pub const MAX_PENDING: usize = 20;
/// Upper bound for one sealed photo; larger files are rejected unread.
const MAX_PHOTO_LEN: u64 = 8 * 1024 * 1024;

/// Kind of failed attempt that triggered a photo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attempt {
    Password,
    Recovery,
    Pin,
    Biometric,
}

impl Attempt {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Recovery => "recovery",
            Self::Pin => "pin",
            Self::Biometric => "biometric",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "password" => Self::Password,
            "recovery" => Self::Recovery,
            "pin" => Self::Pin,
            "biometric" => Self::Biometric,
            _ => return None,
        })
    }
}

/// One opened photo.
pub struct Pending {
    pub at_ms: u64,
    pub attempt: Attempt,
    pub jpeg: Zeroizing<Vec<u8>>,
}

fn key_path(store: &Store) -> PathBuf {
    store.local_dir().join("intruder.zes")
}

fn photo_dir(store: &Store) -> PathBuf {
    store.local_dir().join("intruder")
}

fn kek_cipher(vk: &VaultKey, vault_id: &[u8; 16]) -> Aes256Gcm {
    let kek = hkdf32(vk.as_bytes(), vault_id, labels::INTRUDER_KEK);
    Aes256Gcm::new(&Key::<Aes256Gcm>::from(*kek))
}

fn key_aad(vault_id: &[u8; 16], pk: &[u8; PK_LEN]) -> Vec<u8> {
    [labels::INTRUDER_KEY, vault_id, pk].concat()
}

fn photo_info(vault_id: &[u8; 16]) -> Vec<u8> {
    [labels::INTRUDER_PHOTO, vault_id].concat()
}

fn photo_header(vault_id: &[u8; 16]) -> [u8; PHOTO_HEADER_LEN] {
    let mut h = [0u8; PHOTO_HEADER_LEN];
    h[..4].copy_from_slice(PHOTO_MAGIC);
    h[4..6].copy_from_slice(&VERSION.to_be_bytes());
    h[6..].copy_from_slice(vault_id);
    h
}

/// Key file contents for a new key pair derived from `ikm`. Random draw: wrap nonce.
pub fn key_file(
    vk: &VaultKey,
    vault_id: &[u8; 16],
    ikm: &[u8; 32],
    rng: &mut impl RandomSource,
) -> Result<Vec<u8>> {
    let (sk, pk) = Kem::derive_keypair(ikm);
    let sk_bytes: Zeroizing<[u8; 32]> = Zeroizing::new(sk.to_bytes().into());
    let pk: [u8; PK_LEN] = pk.to_bytes().into();
    let nonce = rng::array::<NONCE_LEN>(rng)?;
    let wrapped = kek_cipher(vk, vault_id)
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: sk_bytes.as_slice(),
                aad: &key_aad(vault_id, &pk),
            },
        )
        .map_err(|_| Error::Crypto)?;
    if wrapped.len() != WRAPPED_LEN {
        return Err(Error::Crypto);
    }
    let mut out = Vec::with_capacity(KEY_FILE_LEN);
    out.extend_from_slice(KEY_MAGIC);
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(&pk);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&wrapped);
    Ok(out)
}

/// Splits a key file into public key, nonce and wrapped private key.
fn parse_key_file(b: &[u8]) -> Result<([u8; PK_LEN], [u8; NONCE_LEN], &[u8])> {
    if b.len() != KEY_FILE_LEN || &b[..4] != KEY_MAGIC || b[4..6] != VERSION.to_be_bytes() {
        return Err(Error::Corrupt);
    }
    let pk = b[6..6 + PK_LEN].try_into().map_err(|_| Error::Corrupt)?;
    let nonce = b[6 + PK_LEN..6 + PK_LEN + NONCE_LEN]
        .try_into()
        .map_err(|_| Error::Corrupt)?;
    Ok((pk, nonce, &b[6 + PK_LEN + NONCE_LEN..]))
}

/// Unwraps the private key; fails closed if the file or the bound public key was changed.
pub(crate) fn unwrap_sk(
    key_file: &[u8],
    vk: &VaultKey,
    vault_id: &[u8; 16],
) -> Result<<Kem as hpke::Kem>::PrivateKey> {
    let (pk, nonce, wrapped) = parse_key_file(key_file)?;
    let sk = Zeroizing::new(
        kek_cipher(vk, vault_id)
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: wrapped,
                    aad: &key_aad(vault_id, &pk),
                },
            )
            .map_err(|_| Error::Corrupt)?,
    );
    let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(&sk).map_err(|_| Error::Corrupt)?;
    if Kem::sk_to_pk(&sk).to_bytes().as_slice() != pk {
        return Err(Error::Corrupt);
    }
    Ok(sk)
}

/// Photo plaintext: CBOR `{"v": 1, "at": ms, "attempt": tstr, "jpeg": bstr}`.
fn photo_plaintext(at_ms: u64, attempt: Attempt, jpeg: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(cbor::encode(&Value::map([
        ("v", Value::Uint(1)),
        ("at", Value::Uint(at_ms)),
        ("attempt", Value::text(attempt.as_str())),
        ("jpeg", Value::bytes(jpeg)),
    ]))?))
}

/// Seals one photo to the public key in `key_file`; returns the photo file contents.
pub(crate) fn seal(
    key_file: &[u8],
    vault_id: &[u8; 16],
    at_ms: u64,
    attempt: Attempt,
    jpeg: &[u8],
) -> Result<Vec<u8>> {
    seal_using(
        key_file,
        vault_id,
        at_ms,
        attempt,
        jpeg,
        |pk, info, pt, aad| {
            hpke::single_shot_seal::<AesGcm256, HkdfSha256, Kem>(&OpModeS::Base, pk, info, pt, aad)
        },
    )
}

type SealOutput = core::result::Result<(<Kem as hpke::Kem>::EncappedKey, Vec<u8>), hpke::HpkeError>;

fn seal_using(
    key_file: &[u8],
    vault_id: &[u8; 16],
    at_ms: u64,
    attempt: Attempt,
    jpeg: &[u8],
    seal: impl FnOnce(&<Kem as hpke::Kem>::PublicKey, &[u8], &[u8], &[u8]) -> SealOutput,
) -> Result<Vec<u8>> {
    let (pk, _, _) = parse_key_file(key_file)?;
    let pk = <Kem as hpke::Kem>::PublicKey::from_bytes(&pk).map_err(|_| Error::Corrupt)?;
    let header = photo_header(vault_id);
    let pt = photo_plaintext(at_ms, attempt, jpeg)?;
    let (enc, ct) = seal(&pk, &photo_info(vault_id), &pt, &header).map_err(|_| Error::Crypto)?;
    let mut out = Vec::with_capacity(PHOTO_HEADER_LEN + ENC_LEN + ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&enc.to_bytes());
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Test vectors only: `seal` with the ephemeral key drawn from `rng`.
#[cfg(feature = "test-vectors")]
pub fn seal_with(
    key_file: &[u8],
    vault_id: &[u8; 16],
    at_ms: u64,
    attempt: Attempt,
    jpeg: &[u8],
    rng: &mut impl RandomSource,
) -> Result<Vec<u8>> {
    struct VectorRng<'a, R>(&'a mut R);
    impl<R: RandomSource> hpke::rand_core::TryRng for VectorRng<'_, R> {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> core::result::Result<u32, Self::Error> {
            let mut b = [0u8; 4];
            self.try_fill_bytes(&mut b)?;
            Ok(u32::from_le_bytes(b))
        }
        fn try_next_u64(&mut self) -> core::result::Result<u64, Self::Error> {
            let mut b = [0u8; 8];
            self.try_fill_bytes(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Self::Error> {
            self.0
                .fill(dst)
                .expect("seeded test-vector randomness does not fail");
            Ok(())
        }
    }
    impl<R: RandomSource> hpke::rand_core::TryCryptoRng for VectorRng<'_, R> {}
    seal_using(
        key_file,
        vault_id,
        at_ms,
        attempt,
        jpeg,
        |pk, info, pt, aad| {
            hpke::single_shot_seal_with_rng::<AesGcm256, HkdfSha256, Kem>(
                &OpModeS::Base,
                pk,
                info,
                pt,
                aad,
                &mut VectorRng(rng),
            )
        },
    )
}

/// Test vectors only: opens a photo file with the key file and the vault key.
#[cfg(feature = "test-vectors")]
pub fn open_with_key_file(
    key_file: &[u8],
    vk: &VaultKey,
    vault_id: &[u8; 16],
    file: &[u8],
) -> Result<Pending> {
    open(&unwrap_sk(key_file, vk, vault_id)?, vault_id, file)
}

/// Opens one photo file; any format, vault or authentication mismatch is `Corrupt`.
pub(crate) fn open(
    sk: &<Kem as hpke::Kem>::PrivateKey,
    vault_id: &[u8; 16],
    file: &[u8],
) -> Result<Pending> {
    let header = photo_header(vault_id);
    if file.len() < PHOTO_HEADER_LEN + ENC_LEN || file[..PHOTO_HEADER_LEN] != header {
        return Err(Error::Corrupt);
    }
    let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(
        &file[PHOTO_HEADER_LEN..PHOTO_HEADER_LEN + ENC_LEN],
    )
    .map_err(|_| Error::Corrupt)?;
    let pt = Zeroizing::new(
        hpke::single_shot_open::<AesGcm256, HkdfSha256, Kem>(
            &OpModeR::Base,
            sk,
            &enc,
            &photo_info(vault_id),
            &file[PHOTO_HEADER_LEN + ENC_LEN..],
            &header,
        )
        .map_err(|_| Error::Corrupt)?,
    );
    let v = cbor::decode(&pt).map_err(|_| Error::Corrupt)?;
    if v.get("v").and_then(Value::as_u64) != Some(1) {
        return Err(Error::Corrupt);
    }
    Ok(Pending {
        at_ms: v.get("at").and_then(Value::as_u64).ok_or(Error::Corrupt)?,
        attempt: v
            .get("attempt")
            .and_then(Value::as_str)
            .and_then(Attempt::parse)
            .ok_or(Error::Corrupt)?,
        jpeg: Zeroizing::new(
            v.get("jpeg")
                .and_then(Value::as_bytes)
                .ok_or(Error::Corrupt)?
                .to_vec(),
        ),
    })
}

// MARK: Files

pub(crate) fn read_key_file(store: &Store) -> Result<Option<Vec<u8>>> {
    match fs::read(key_path(store)) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Error::Io),
    }
}

pub(crate) fn is_enabled(store: &Store) -> bool {
    key_path(store).is_file()
}

/// Writes a new key file; pending photos of an older key are deleted.
pub(crate) fn enable(
    store: &Store,
    vk: &VaultKey,
    vault_id: &[u8; 16],
    rng: &mut impl RandomSource,
) -> Result<()> {
    use std::io::Write;
    let ikm = Zeroizing::new(rng::array::<32>(rng)?);
    let bytes = key_file(vk, vault_id, &ikm, rng)?;
    delete_pending(store)?;
    store.write_atomic(&key_path(store), |f| {
        f.write_all(&bytes).map_err(|_| Error::Io)
    })
}

/// Removes the key file and all pending photos.
pub(crate) fn disable(store: &Store) -> Result<()> {
    match fs::remove_file(key_path(store)) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(Error::Io),
    }
    delete_pending(store)
}

/// Pending photo files, oldest first (by modification time, then name).
fn pending_files(store: &Store) -> Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(photo_dir(store)) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(Error::Io),
    };
    let mut files: Vec<(std::time::SystemTime, PathBuf)> = entries
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_str()
                .and_then(|n| n.strip_suffix(EXT))
                .is_some_and(|id| is_lower_hex(id, 32))
        })
        .map(|e| {
            let at = e
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            (at, e.path())
        })
        .collect();
    files.sort();
    Ok(files.into_iter().map(|(_, p)| p).collect())
}

#[cfg(test)]
pub(crate) fn pending_count(store: &Store) -> usize {
    pending_files(store).map(|f| f.len()).unwrap_or(0)
}

/// Seals and stores one photo while the vault is locked. Does nothing if the feature is off.
/// Keeps at most `MAX_PENDING` photos by deleting the oldest.
pub(crate) fn capture(
    store: &Store,
    vault_id: &[u8; 16],
    at_ms: u64,
    attempt: Attempt,
    jpeg: &[u8],
) -> Result<bool> {
    use std::io::Write;
    let Some(key) = read_key_file(store)? else {
        return Ok(false);
    };
    let sealed = seal(&key, vault_id, at_ms, attempt, jpeg)?;
    let files = pending_files(store)?;
    for old in files
        .iter()
        .take((files.len() + 1).saturating_sub(MAX_PENDING))
    {
        let _ = fs::remove_file(old);
    }
    let id = rng::array::<16>(&mut rng::OsRandom)?;
    let path = photo_dir(store).join(format!("{}{EXT}", hex_id(&id)));
    store.write_atomic(&path, |f| f.write_all(&sealed).map_err(|_| Error::Io))?;
    Ok(true)
}

/// Opens all pending photos (oldest first). Files that do not open are deleted and counted.
pub(crate) fn open_pending(
    store: &Store,
    vk: &VaultKey,
    vault_id: &[u8; 16],
) -> Result<(Vec<Pending>, u32)> {
    let files = pending_files(store)?;
    if files.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let sk = match read_key_file(store)? {
        Some(k) => unwrap_sk(&k, vk, vault_id).ok(),
        None => None,
    };
    let mut opened = Vec::new();
    let mut rejected = 0u32;
    for path in files {
        let photo = sk.as_ref().and_then(|sk| {
            let len = fs::metadata(&path).ok()?.len();
            if len > MAX_PHOTO_LEN {
                return None;
            }
            open(sk, vault_id, &fs::read(&path).ok()?).ok()
        });
        match photo {
            Some(p) => opened.push(p),
            None => {
                rejected += 1;
                let _ = fs::remove_file(&path);
            }
        }
    }
    Ok((opened, rejected))
}

/// Deletes all pending photo files.
pub(crate) fn delete_pending(store: &Store) -> Result<()> {
    for path in pending_files(store)? {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Error::Io),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::OsRandom;

    const VAULT: [u8; 16] = [7; 16];

    fn vk() -> VaultKey {
        VaultKey::from_bytes([9; 32])
    }

    #[test]
    fn seal_and_open_round_trip() {
        let key = key_file(&vk(), &VAULT, &[1; 32], &mut OsRandom).unwrap();
        let sealed = seal(&key, &VAULT, 1_700_000_000_000, Attempt::Pin, b"jpeg bytes").unwrap();
        let sk = unwrap_sk(&key, &vk(), &VAULT).unwrap();
        let p = open(&sk, &VAULT, &sealed).unwrap();
        assert_eq!(p.at_ms, 1_700_000_000_000);
        assert_eq!(p.attempt, Attempt::Pin);
        assert_eq!(p.jpeg.as_slice(), b"jpeg bytes");
    }

    #[test]
    fn wrong_vault_key_or_vault_fails_closed() {
        let key = key_file(&vk(), &VAULT, &[1; 32], &mut OsRandom).unwrap();
        assert!(unwrap_sk(&key, &VaultKey::from_bytes([8; 32]), &VAULT).is_err());
        assert!(unwrap_sk(&key, &vk(), &[6; 16]).is_err());
        let sealed = seal(&key, &VAULT, 1, Attempt::Password, b"x").unwrap();
        let sk = unwrap_sk(&key, &vk(), &VAULT).unwrap();
        assert!(open(&sk, &[6; 16], &sealed).is_err());
    }

    #[test]
    fn swapped_public_key_or_tampered_photo_fails() {
        let key = key_file(&vk(), &VAULT, &[1; 32], &mut OsRandom).unwrap();
        let other = key_file(&vk(), &VAULT, &[2; 32], &mut OsRandom).unwrap();
        // Public key of another pair with the original wrapped key: AAD no longer matches.
        let mut swapped = key.clone();
        swapped[6..38].copy_from_slice(&other[6..38]);
        assert!(unwrap_sk(&swapped, &vk(), &VAULT).is_err());

        let mut sealed = seal(&key, &VAULT, 1, Attempt::Biometric, b"photo").unwrap();
        let sk = unwrap_sk(&key, &vk(), &VAULT).unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 1;
        assert!(open(&sk, &VAULT, &sealed).is_err());
    }

    #[test]
    fn capture_keeps_at_most_twenty_and_open_clears_bad_files() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        assert!(!capture(&store, &VAULT, 1, Attempt::Pin, b"x").unwrap());
        enable(&store, &vk(), &VAULT, &mut OsRandom).unwrap();
        for i in 0..(MAX_PENDING as u64 + 3) {
            assert!(capture(&store, &VAULT, i, Attempt::Password, b"x").unwrap());
        }
        assert_eq!(pending_count(&store), MAX_PENDING);
        fs::write(
            photo_dir(&store).join(format!("{}{EXT}", "ab".repeat(16))),
            b"junk",
        )
        .unwrap();
        let (opened, rejected) = open_pending(&store, &vk(), &VAULT).unwrap();
        assert_eq!(opened.len(), MAX_PENDING);
        assert_eq!(rejected, 1);
        delete_pending(&store).unwrap();
        assert_eq!(pending_count(&store), 0);
        disable(&store).unwrap();
        assert!(!is_enabled(&store));
    }
}

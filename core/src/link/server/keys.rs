//! The link key of a server vault and what comes from it (crypto §6.9.1–§6.9.3).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::XChaCha20Poly1305;
use zeroize::Zeroizing;

use super::zelt::keys::{derive, server_fp};
use super::zelt::proof::proof;
use super::{ENTRY_LEN, HEADER_LEN};
use crate::keys::{key_type, VaultKey};
use crate::rng::{self, OsRandom, RandomSource};
use crate::{Error, Result};

const ENTRY: &[u8] = b"zeroenclave v1 link-entry";
const ACCESS: &[u8] = b"zeroenclave v1 link-access";
const HEADER: &[u8] = b"zeroenclave v1 link-header";
const PACK: &[u8] = b"zeroenclave v1 link-pack";
const UPLOAD: &[u8] = b"zeroenclave v1 link-upload";
const NONCE_LEN: usize = 24;

key_type!(
    /// `lk`: random, one per server vault; everything in the container is under it.
    LinkKey
);
impl LinkKey {
    pub fn generate() -> Result<Self> {
        Ok(Self::from_bytes(rng::array(&mut OsRandom)?))
    }

    /// From the platform keychain.
    pub fn restore(bytes: [u8; 32]) -> Self {
        Self::from_bytes(bytes)
    }

    /// For the platform keychain; the only place the key leaves the core.
    pub fn expose_for_keychain(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.as_bytes())
    }

    /// Opens and seals the header record.
    pub(super) fn header_key(&self) -> Zeroizing<[u8; 32]> {
        derive(self.as_bytes(), HEADER)
    }

    /// Vouches for the list of unfinished uploads on this device.
    pub(super) fn upload_key(&self) -> Zeroizing<[u8; 32]> {
        derive(self.as_bytes(), UPLOAD)
    }

    /// Own key for every pack, from its random id.
    pub(super) fn pack_key(&self, pack_id: &[u8; 16]) -> Zeroizing<[u8; 32]> {
        derive(self.as_bytes(), &[PACK, pack_id].concat())
    }

    /// What the server keeps to check proofs. Does not lead back to `lk`.
    pub fn access_key(&self) -> Zeroizing<[u8; 32]> {
        derive(self.as_bytes(), ACCESS)
    }

    /// Proof that this device has `lk`, bound to one tunnel session by its hash.
    pub fn proof(&self, session_hash: &[u8; 32]) -> [u8; 32] {
        proof(&self.access_key(), session_hash)
    }

    fn entry_cipher(vk_main: &VaultKey) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new((&*derive(vk_main.as_bytes(), ENTRY)).into())
    }

    /// The entry block for a vault header, with `lk` sealed under the main vault's key.
    pub fn seal_entry(
        &self,
        vault_zev: &[u8],
        vk_main: &VaultKey,
        server_id: &[u8; 32],
    ) -> Result<Vec<u8>> {
        self.seal_entry_with(vault_zev, vk_main, &server_fp(server_id), &mut OsRandom)
    }

    pub(super) fn seal_entry_with(
        &self,
        vault_zev: &[u8],
        vk_main: &VaultKey,
        server_fp: &[u8; 32],
        rng: &mut impl RandomSource,
    ) -> Result<Vec<u8>> {
        if vault_zev.len() != HEADER_LEN {
            return Err(Error::HeaderFormat);
        }
        let nonce = rng::array::<NONCE_LEN>(rng)?;
        let payload = Payload {
            msg: self.as_bytes(),
            aad: &[ENTRY, server_fp].concat(),
        };
        let sealed = Self::entry_cipher(vk_main)
            .encrypt((&nonce).into(), payload)
            .map_err(|_| Error::Crypto)?;
        Ok([vault_zev, &nonce, &sealed].concat())
    }

    /// `lk` from an entry block; `None` if it was not sealed by this vault for this server.
    pub fn open_entry(entry: &[u8], vk_main: &VaultKey, server_id: &[u8; 32]) -> Option<Self> {
        Self::open_entry_with(entry, vk_main, &server_fp(server_id))
    }

    pub(super) fn open_entry_with(
        entry: &[u8],
        vk_main: &VaultKey,
        server_fp: &[u8; 32],
    ) -> Option<Self> {
        if entry.len() != ENTRY_LEN {
            return None;
        }
        let (nonce, sealed) = entry[HEADER_LEN..].split_first_chunk::<NONCE_LEN>()?;
        let payload = Payload {
            msg: sealed,
            aad: &[ENTRY, server_fp].concat(),
        };
        let plain = Self::entry_cipher(vk_main)
            .decrypt(nonce.into(), payload)
            .ok()
            .map(Zeroizing::new)?;
        Some(Self::from_bytes(plain.as_slice().try_into().ok()?))
    }
}

/// `vault.zev` of an entry block: what the master password is checked against.
pub fn entry_header(entry: &[u8]) -> Option<&[u8]> {
    (entry.len() == ENTRY_LEN).then(|| &entry[..HEADER_LEN])
}

/// The same entry block with another header: for a device that changes a header without having
/// the main vault open, so it cannot seal `lk` again.
pub fn with_header(entry: &[u8], vault_zev: &[u8]) -> Option<Vec<u8>> {
    (entry.len() == ENTRY_LEN && vault_zev.len() == HEADER_LEN)
        .then(|| [vault_zev, &entry[HEADER_LEN..]].concat())
}

//! Names and keys of ZELT: device, server and pairing (crypto §6.9.4, §6.9.5, §6.9.7).

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::keys::key_type;
use crate::rng::{self, OsRandom};
use crate::Result;

const DEVICE: &[u8] = b"zeroenclave v1 link-device";
const SERVER: &[u8] = b"zeroenclave v1 link-server";
const DEVICE_ID: &[u8] = b"zeroenclave v1 zelt-device-id";
const PAIR: &[u8] = b"zeroenclave v1 zelt-pair";
const PAIR_CODE: &[u8] = b"zeroenclave v1 zelt-pair-code";

key_type!(
    /// `dk`: random, shared with one server since the pairing; proves this device to it and it to
    /// this device.
    DeviceSecret
);

/// HKDF-SHA256 with the empty salt.
pub(crate) fn derive(ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, ikm)
        .expand(info, &mut *out)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

/// Pairing key from the token in a QR code.
pub(crate) fn token_key(token: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    derive(token, PAIR)
}

/// Pairing key from a code typed by hand, without separators.
pub(crate) fn code_key(code: &str) -> Zeroizing<[u8; 32]> {
    derive(code.as_bytes(), PAIR_CODE)
}

pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

/// `server_fp` (crypto §6.9.5); also the `account` of a server link (sync.md §2).
pub fn server_fp(server_id: &[u8; 32]) -> [u8; 32] {
    sha256(&[SERVER, server_id])
}

/// `device_fp` (crypto §6.9.4).
pub fn device_fp(device_id: &[u8; 32]) -> [u8; 32] {
    sha256(&[DEVICE, device_id])
}

impl DeviceSecret {
    pub fn generate() -> Result<Self> {
        Ok(Self::from_bytes(rng::array(&mut OsRandom)?))
    }

    /// From the platform keychain.
    pub fn restore(bytes: [u8; 32]) -> Self {
        Self::from_bytes(bytes)
    }

    /// For the platform keychain; the only place the secret leaves the core.
    pub fn expose_for_keychain(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.as_bytes())
    }

    /// The name of this device on the server; says nothing about the key.
    pub fn public(&self) -> [u8; 32] {
        *derive(self.as_bytes(), DEVICE_ID)
    }

    pub(crate) fn secret(&self) -> &[u8; 32] {
        self.as_bytes()
    }
}

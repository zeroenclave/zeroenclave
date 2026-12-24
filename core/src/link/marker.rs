//! End marker `ended.zes` (crypto §6.8.2): written by the main vault when Enclave Link is
//! turned off everywhere, verified by the main vault on the other devices.

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::kdf::{hkdf32, labels};
use crate::keys::VaultKey;

const MAGIC: &[u8; 4] = b"ZENE";
const VERSION: u16 = 1;
const BODY_LEN: usize = 4 + 2 + 16 + 8;
pub const MARKER_LEN: usize = BODY_LEN + 32;

fn mac(vk: &VaultKey, vault_id: &[u8; 16], body: &[u8]) -> Hmac<Sha256> {
    let key = hkdf32(vk.as_bytes(), vault_id, labels::LINK_END);
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&*key).expect("HMAC accepts any key length");
    m.update(body);
    m
}

/// `ended = body || HMAC(end_key, body)`, `body = "ZENE" || u16(1) || vault_id || u64(at_ms)`.
pub fn build(vk: &VaultKey, vault_id: &[u8; 16], at_ms: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(MARKER_LEN);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(vault_id);
    out.extend_from_slice(&at_ms.to_be_bytes());
    let tag = mac(vk, vault_id, &out).finalize().into_bytes();
    out.extend_from_slice(&tag);
    out
}

/// The marker's time if it verifies under the main vault key for `vault_id`.
pub fn verify(bytes: &[u8], vk: &VaultKey, vault_id: &[u8; 16]) -> Option<u64> {
    if bytes.len() != MARKER_LEN
        || &bytes[..4] != MAGIC
        || bytes[4..6] != VERSION.to_be_bytes()
        || &bytes[6..22] != vault_id
    {
        return None;
    }
    let (body, tag) = bytes.split_at(BODY_LEN);
    mac(vk, vault_id, body).verify_slice(tag).ok()?;
    Some(u64::from_be_bytes(
        body[22..30].try_into().expect("fixed layout"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_round_trip_and_tamper() {
        let vk = VaultKey::from_bytes([3; 32]);
        let m = build(&vk, &[9; 16], 1234);
        assert_eq!(m.len(), MARKER_LEN);
        assert_eq!(verify(&m, &vk, &[9; 16]), Some(1234));
        assert_eq!(verify(&m, &VaultKey::from_bytes([4; 32]), &[9; 16]), None);
        assert_eq!(verify(&m, &vk, &[8; 16]), None);
        let mut bad = m.clone();
        bad[25] ^= 1;
        assert_eq!(verify(&bad, &vk, &[9; 16]), None);
        assert_eq!(verify(&m[..61], &vk, &[9; 16]), None);
    }
}

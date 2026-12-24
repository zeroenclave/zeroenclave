//! The access proof of ZELT (crypto §6.9.2): a device has the link key of the server's vault.

use hmac::{Hmac, Mac};
use sha2::Sha256;

const PROOF: &[u8] = b"zeroenclave v1 zelt-access-proof";

/// Bound to one session by its hash, so it is of no use in another one.
pub(crate) fn proof(access_key: &[u8; 32], session_hash: &[u8; 32]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(access_key).expect("any key length");
    m.update(PROOF);
    m.update(session_hash);
    m.finalize().into_bytes().into()
}

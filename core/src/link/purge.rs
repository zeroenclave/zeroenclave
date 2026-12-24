//! The purge order (crypto §7.1): the duress password destroys the vault on every device and in
//! every storage. The order is made when the duress password is set, sealed under it, and checked
//! by the other devices against a hash, also while their vault is locked. No signature is needed:
//! there is one order per vault, and it counts once.

use std::io::Write;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::XChaCha20Poly1305;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::kdf::{hkdf32, labels};
use crate::keys::{MasterKey, VaultKey};
use crate::rng::{self, OsRandom};
use crate::store::Store;

const MAGIC: &[u8; 4] = b"ZEPU";
/// 1 was signed with Ed25519 and never released.
const VERSION: u16 = 2;
const BODY_LEN: usize = 4 + 2 + 16;
pub const ORDER_LEN: usize = BODY_LEN + 32;
const NONCE_LEN: usize = 24;
pub const SEALED_LEN: usize = NONCE_LEN + ORDER_LEN + 16;

/// The secret that is the order. Nobody but the main vault can derive it. It is the same for the
/// life of the vault, so a device that stayed locked since the duress password was set still
/// knows the order; the price is that an older order stays valid (crypto §7.1).
fn secret(vk: &VaultKey, vault_id: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    hkdf32(vk.as_bytes(), vault_id, labels::PURGE_KEY)
}

fn hash(vault_id: &[u8], secret: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(labels::PURGE_ORDER);
    h.update(vault_id);
    h.update(secret);
    h.finalize().into()
}

/// What every device keeps to check an order. Recognizes one, but cannot make one.
pub fn check_value(vk: &VaultKey, vault_id: &[u8; 16]) -> [u8; 32] {
    hash(vault_id, &*secret(vk, vault_id))
}

/// `order = "ZEPU" || u16(2) || vault_id || secret`.
pub fn build(vk: &VaultKey, vault_id: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ORDER_LEN);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(vault_id);
    out.extend_from_slice(&*secret(vk, vault_id));
    out
}

fn well_formed(order: &[u8]) -> bool {
    order.len() == ORDER_LEN && &order[..4] == MAGIC && order[4..6] == VERSION.to_be_bytes()
}

pub fn verify(order: &[u8], check_value: &[u8; 32], vault_id: &[u8; 16]) -> bool {
    if !well_formed(order) || &order[6..BODY_LEN] != vault_id {
        return false;
    }
    hash(vault_id, &order[BODY_LEN..]).ct_eq(check_value).into()
}

fn cipher(mk: &MasterKey, vault_id: &[u8; 16]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new((&*hkdf32(mk.as_bytes(), vault_id, labels::PURGE_SEAL)).into())
}

/// Seals the order under the master key of the duress password.
pub(crate) fn seal(order: &[u8], mk: &MasterKey, vault_id: &[u8; 16]) -> Result<Vec<u8>> {
    let nonce = rng::array::<NONCE_LEN>(&mut OsRandom)?;
    let sealed = cipher(mk, vault_id)
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: order,
                aad: vault_id,
            },
        )
        .map_err(|_| Error::InvalidInput)?;
    Ok([&nonce[..], &sealed].concat())
}

pub(crate) fn unseal(sealed: &[u8], mk: &MasterKey, vault_id: &[u8; 16]) -> Option<Vec<u8>> {
    if sealed.len() != SEALED_LEN {
        return None;
    }
    let (nonce, msg) = sealed.split_at(NONCE_LEN);
    let nonce: &[u8; NONCE_LEN] = nonce.try_into().ok()?;
    let payload = Payload { msg, aad: vault_id };
    cipher(mk, vault_id).decrypt(nonce.into(), payload).ok()
}

fn sealed_path(store: &Store) -> std::path::PathBuf {
    store.local_dir().join("purge.zes")
}

/// Keeps the sealed order where a locked device finds it. The file is always there, written
/// anew at every unlock, and holds the same bytes from one unlock to the next either way: without
/// a duress password a filler that only `vk` can make, which looks like a sealed order. Two
/// copies of the file therefore do not tell whether one is set (security review 2026-12-21, P1).
pub(crate) fn store_sealed(
    store: &Store,
    sealed: Option<&[u8]>,
    vk: &VaultKey,
    vault_id: &[u8; 16],
) -> Result<()> {
    let bytes = match sealed.filter(|s| s.len() == SEALED_LEN) {
        Some(s) => s.to_vec(),
        None => {
            let mut fill = vec![0; SEALED_LEN];
            hkdf::Hkdf::<Sha256>::new(Some(vault_id), vk.as_bytes())
                .expand(labels::PURGE_FILL, &mut fill)
                .expect("94 bytes is a valid HKDF-SHA256 output length");
            fill
        }
    };
    store.write_atomic(&sealed_path(store), |f| {
        f.write_all(&bytes).map_err(|_| Error::Io)
    })
}

pub(crate) fn read_sealed(store: &Store) -> Option<Vec<u8>> {
    std::fs::read(sealed_path(store)).ok()
}

/// Outside `local/`, so it survives the shredding it announces.
fn outbox(store: &Store) -> std::path::PathBuf {
    store.root().join("outbox.zes")
}

pub(crate) fn post(store: &Store, order: &[u8]) -> Result<()> {
    store.write_atomic(&outbox(store), |f| {
        f.write_all(order).map_err(|_| Error::Io)
    })
}

/// An order that still has to reach the storage of the destroyed vault.
pub fn pending(root: &std::path::Path) -> Option<Vec<u8>> {
    std::fs::read(outbox(&Store::new(root)))
        .ok()
        .filter(|o| well_formed(o))
}

/// The order has arrived.
pub fn delivered(root: &std::path::Path) -> Result<()> {
    match std::fs::remove_file(outbox(&Store::new(root))) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(Error::Io),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_order_counts_for_its_vault_only() {
        let vk = VaultKey::from_bytes([3; 32]);
        let id = [9; 16];
        let pk = check_value(&vk, &id);
        let order = build(&vk, &id);
        assert_eq!(order.len(), ORDER_LEN);
        assert!(verify(&order, &pk, &id));
        assert!(!verify(&order, &pk, &[8; 16]));
        assert!(!verify(
            &order,
            &check_value(&VaultKey::from_bytes([4; 32]), &id),
            &id
        ));
        assert!(!verify(&order[..ORDER_LEN - 1], &pk, &id));
        for i in 0..ORDER_LEN {
            let mut bad = order.clone();
            bad[i] ^= 1;
            assert!(!verify(&bad, &pk, &id), "byte {i}");
        }
        // knowing what devices keep is not enough
        let forged = [&order[..BODY_LEN], &pk[..]].concat();
        assert!(!verify(&forged, &pk, &id));
    }

    #[test]
    fn only_the_duress_password_unseals_it() {
        let (mk, id) = (MasterKey::from_bytes([5; 32]), [9; 16]);
        let order = build(&VaultKey::from_bytes([3; 32]), &id);
        let sealed = seal(&order, &mk, &id).unwrap();
        assert_eq!(sealed.len(), SEALED_LEN);
        assert_eq!(unseal(&sealed, &mk, &id).unwrap(), order);
        assert!(unseal(&sealed, &MasterKey::from_bytes([6; 32]), &id).is_none());
        assert!(unseal(&sealed, &mk, &[8; 16]).is_none());
        assert!(unseal(&[7; SEALED_LEN], &mk, &id).is_none());
    }
}

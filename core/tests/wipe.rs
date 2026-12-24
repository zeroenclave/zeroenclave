//! Cipher objects hold a copy of their key: it has to be wiped when they go (crypto §11,
//! security review 2026-12-21, M1).

use std::mem::{size_of, MaybeUninit};

fn wiped<T>(make: impl FnOnce() -> T) {
    let mut slot = Box::new(MaybeUninit::<T>::zeroed());
    let bytes = |slot: &MaybeUninit<T>| -> Vec<u8> {
        let p = slot.as_ptr().cast::<u8>();
        (0..size_of::<T>())
            .map(|i| unsafe { p.add(i).read_volatile() })
            .collect()
    };
    slot.write(make());
    assert!(bytes(&slot).iter().any(|b| *b != 0), "holds a key");
    unsafe { slot.assume_init_drop() };
    assert!(
        bytes(&slot).iter().all(|b| *b == 0),
        "{} not wiped",
        std::any::type_name::<T>()
    );
}

#[test]
fn chacha20_poly1305_keys_are_wiped() {
    use chacha20poly1305::{ChaCha20Poly1305, KeyInit, XChaCha20Poly1305};
    wiped(|| ChaCha20Poly1305::new(&[7; 32].into()));
    wiped(|| XChaCha20Poly1305::new(&[7; 32].into()));
}

/// The aes-gcm that hpke brings for the intruder photo.
#[test]
fn the_second_aes_gcm_wipes_too() {
    use aes_gcm_hpke::{Aes256Gcm, KeyInit};
    wiped(|| Aes256Gcm::new(&[7; 32].into()));
}

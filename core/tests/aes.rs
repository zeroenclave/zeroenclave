//! AES on the instructions of the chip (`.cargo/config.toml`): the same output and the same wiping
//! as in software. The vault's own vectors run on it as well.

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes256;

#[cfg(all(target_arch = "aarch64", target_vendor = "apple", not(aes_armv8)))]
compile_error!(".cargo/config.toml was not read: AES would run in software");

/// FIPS 197, appendix C.3.
#[test]
fn fips_197() {
    let key: [u8; 32] = std::array::from_fn(|i| i as u8);
    let plain: [u8; 16] = std::array::from_fn(|i| 0x11 * i as u8);
    let cipher = Aes256::new(&key.into());
    let mut block = plain.into();
    cipher.encrypt_block(&mut block);
    assert_eq!(hex::encode(block), "8ea2b7ca516745bfeafc49904b496089");
    cipher.decrypt_block(&mut block);
    assert_eq!(block.as_slice(), plain);
}

/// An AES-256 key schedule contains the key itself.
#[test]
fn round_keys_are_wiped_on_drop() {
    use std::mem::{size_of, MaybeUninit};
    let mut slot = Box::new(MaybeUninit::<Aes256>::zeroed());
    let bytes = |slot: &MaybeUninit<Aes256>| -> Vec<u8> {
        let p = slot.as_ptr().cast::<u8>();
        (0..size_of::<Aes256>())
            .map(|i| unsafe { p.add(i).read_volatile() })
            .collect()
    };
    let key: [u8; 32] = std::array::from_fn(|i| i as u8 + 1);
    slot.write(Aes256::new(&key.into()));
    let before = bytes(&slot);
    assert!(before.iter().filter(|b| **b != 0).count() > 200);
    unsafe { slot.assume_init_drop() };
    assert!(bytes(&slot).iter().all(|b| *b == 0));
}

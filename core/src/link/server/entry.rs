//! Opening the entry block on a new device (crypto §6.9.2): the password is checked here, on the
//! device, before the server hands out anything else.

use super::keys::{entry_header, LinkKey};
use crate::header::{self, UnlockOutcome, VaultHeader, MAIN_SLOT};
use crate::{Error, RecoveryKey, Result};

fn header_of(entry: &[u8]) -> Result<VaultHeader> {
    VaultHeader::parse(entry_header(entry).ok_or(Error::HeaderFormat)?)
}

fn link_key(entry: &[u8], vk: &crate::VaultKey, server_pk: &[u8; 32]) -> Result<LinkKey> {
    LinkKey::open_entry(entry, vk, server_pk).ok_or(Error::HeaderTampered)
}

/// The link key for the main vault's master password. Every other password is wrong here, also
/// the duress password: there is nothing on this device yet that could be erased.
pub fn open_with_password(entry: &[u8], password: &str, server_pk: &[u8; 32]) -> Result<LinkKey> {
    match header::unlock(&header_of(entry)?, password)? {
        UnlockOutcome::Open(vk, MAIN_SLOT) => link_key(entry, &vk, server_pk),
        _ => Err(Error::WrongPassword),
    }
}

/// The link key for the main vault's recovery key, which then has to set a new password.
pub fn open_with_recovery(entry: &[u8], recovery: &str, server_pk: &[u8; 32]) -> Result<LinkKey> {
    let rk = RecoveryKey::decode(recovery)?;
    match header::unlock_recovery(&header_of(entry)?, &rk)? {
        (vk, MAIN_SLOT) => link_key(entry, &vk, server_pk),
        _ => Err(Error::WrongRecoveryKey),
    }
}

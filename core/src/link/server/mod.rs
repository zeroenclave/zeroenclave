//! Client of the Enclave Link Server, the user's own server as a remote (crypto §6.9,
//! sync.md §12, link-server-api.md).

pub mod client;
pub mod entry;
pub mod format;
pub mod keys;
pub mod packstore;
mod resume;
pub mod zelt;

#[cfg(test)]
mod engine_tests;
#[cfg(test)]
mod fake;
#[cfg(test)]
mod fake_slots;
#[cfg(test)]
mod format_tests;
#[cfg(test)]
mod packstore_tests;
#[cfg(test)]
mod tests;

/// Slot size, 8 MiB (vault-format §10.1).
pub const SLOT: usize = 8_388_608;
/// The part of header slots 0 and 1 that is read and written.
pub const HEADER_REGION: usize = 65_536;
/// Entry block: `vault.zev` and the sealed link key (crypto §6.9.2).
pub const ENTRY_LEN: usize = HEADER_LEN + SEALED_LEN;
/// `vault.zev` of a v2 header.
pub const HEADER_LEN: usize = 1299;
const SEALED_LEN: usize = 72;

/// What can go wrong with the server. No variant carries secrets or server text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ServerError {
    /// No address answered; normal away from home.
    #[error("the server cannot be reached")]
    Unavailable,
    /// The server does not know this device, or the pairing code is not valid (any more).
    #[error("the server refused this device")]
    Refused,
    #[error("the server asks to wait")]
    Busy,
    /// The session has not proven the link key, or the key was changed (crypto §6.9.2).
    #[error("the link key is not proven")]
    Locked,
    #[error("the slot has changed")]
    Stale([u8; 16]),
    #[error("not allowed")]
    NotAllowed,
    #[error("the server has no space left")]
    NoSpace,
    /// An answer that no correct server gives.
    #[error("unexpected answer from the server")]
    Protocol,
    #[error("the server failed")]
    Failed,
    #[error("random number generator failure")]
    Rng,
}

pub type ServerResult<T> = Result<T, ServerError>;

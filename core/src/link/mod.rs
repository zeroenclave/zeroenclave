//! Enclave Link: sync of the encrypted file set through a remote store (sync.md).

pub mod engine;
pub mod marker;
pub mod merge;
pub mod ops;
pub mod purge;
pub mod remote;
pub mod server;
pub mod state;
pub mod validate;

#[cfg(test)]
mod tests;

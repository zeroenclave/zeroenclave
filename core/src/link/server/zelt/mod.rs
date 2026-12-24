//! ZELT v1, the Zero Enclave Link Transport: the protocol between the app and the Enclave Link
//! Server (crypto §6.9.4 to §6.9.7, link-server-api.md §5), device side.
//!
//! - `keys`: names and keys of device and server, pairing keys
//! - `pairing`: QR code, typed code, fingerprints
//! - `tunnel`: handshake with the shared key and ML-KEM-1024, and the encrypted session
//! - `proof`: the access proof
//!
//! Vectors: `test-vectors/zelt.json`, made and checked by `zelt.py`.

pub mod keys;
pub mod pairing;
pub(crate) mod proof;
pub mod tunnel;

#![forbid(unsafe_code)]

mod biometric;
mod cbor;
mod error;
mod export;
mod header;
mod header_v1;
mod intruder;
mod journal;
mod kdf;
mod keys;
pub mod link;
mod local;
mod object;
mod recovery;
mod rng;
mod store;
mod stream;
mod vault;

pub use cbor::Value;
pub use error::{Error, Result};
pub use export::{ImportOutcome, ImportSecret};
#[cfg(feature = "test-vectors")]
pub use header::free_seed;
pub use header::{
    add_vault, change_password, clear_sub_vaults, clear_vault, create, export_header,
    free_inner_slot, migrate, rotate_recovery, set_duress, unlock, unlock_recovery, UnlockOutcome,
    VaultHeader, INNER_SLOT, INNER_SLOTS, MAIN_SLOT, SLOT_COUNT,
};
#[cfg(feature = "test-vectors")]
pub use header::{
    add_vault_with, change_password_with, create_with, export_header_with, rotate_recovery_with,
};
#[cfg(feature = "test-vectors")]
pub use header_v1::{create_with as create_v1_with, set_duress as set_duress_v1};
#[cfg(feature = "test-vectors")]
pub use intruder::{
    key_file as intruder_key_file_with, open_with_key_file as intruder_open,
    seal_with as intruder_seal_with,
};
pub use intruder::{Attempt, Pending as IntruderPhoto, MAX_PENDING as MAX_INTRUDER_PHOTOS};
#[cfg(feature = "test-vectors")]
pub use journal::write_segment_with;
pub use journal::{
    clean_album_name, next_t, note_name, read_all_chains, read_device_chain, referenced_objects,
    sweep, write_segment, Album, AlbumId, AlbumKind, Chains, DeviceId, Item, ItemId, ItemKind,
    ItemMeta, Op, Segment, State, NOTE_MIME, TRASH_RETENTION_MS,
};
pub use kdf::{
    auth_key, derive_master_key, duress_tag, password_kek, pin_key, KdfParams, PinSecret, PIN_LEN,
};
pub use keys::VaultKey;
pub use keys::{AuthKey, BioKey, Dek, DuressTag, Kek, MasterKey};
#[cfg(feature = "test-vectors")]
pub use local::write_local_state_with;
pub use local::{check_rollback, device_id, read_local_state, write_local_state, LocalState};
#[cfg(feature = "test-vectors")]
pub use object::write_object_with;
pub use object::{open_object, write_object, ObjectKind, ObjectReader, ObjectWriter};
pub use recovery::{recovery_kek, RecoveryKey};
#[cfg(feature = "test-vectors")]
pub use rng::{RandomSource, SeededRandom};
pub use store::Store;
pub use stream::{StreamDecryptor, StreamEncryptor, CHUNK_SIZE, TAG_LEN};
pub use vault::{
    kdf_calibrate, password_strength, AlbumSummary, GuardedReader, ImportSession, ImportWriter,
    ItemSummary, LinkDevice, LinkView, ObjectId, ObjectRole, RecoveryKeyString, UnlockResult,
    Vault,
};

//! A vault and an export written by 2026.12.2 (header v1, `journal/` layout), made with the
//! code at 340d281: two photos and an album in the vault, a third photo only in the export.

use std::fs;
use std::path::Path;

use zeroenclave_core::{ImportOutcome, ImportSecret, ObjectRole, UnlockResult, Vault};

const PW: &str = "fixture password v1";
const RECOVERY_KEY: &str = "4N27-YN9E-CMQE-F7YV-083J-WN3Q-8N2R-V47A-QMHK-MM0W-3329-9QEW-D73F-FQCR";
const BOOT: u64 = 1;
const NOW: u64 = 2;

fn fixture() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/v1"))
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let dest = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &dest);
        } else {
            fs::copy(e.path(), dest).unwrap();
        }
    }
}

/// The v1 vault in a fresh temporary directory.
fn v1_vault() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    copy_dir(&fixture().join("vault"), dir.path());
    dir
}

fn open(root: &Path, pw: &str) -> Vault {
    match Vault::unlock(root, pw, BOOT, NOW).unwrap() {
        UnlockResult::Open(v) => v,
        _ => panic!("expected Open"),
    }
}

fn originals(v: &Vault) -> Vec<Vec<u8>> {
    let mut out: Vec<_> = v
        .items()
        .unwrap()
        .into_iter()
        .map(|it| {
            v.open_object(it.objects[&ObjectRole::Original])
                .unwrap()
                .read_all()
                .unwrap()
        })
        .collect();
    out.sort();
    out
}

fn photos(names: &[&str]) -> Vec<Vec<u8>> {
    names
        .iter()
        .map(|n| format!("fixture photo {n}").into_bytes())
        .collect()
}

fn header_version(root: &Path) -> u16 {
    let h = fs::read(root.join("vault.zev")).unwrap();
    u16::from_be_bytes([h[4], h[5]])
}

#[test]
fn unlock_migrates_and_keeps_every_item() {
    let dir = v1_vault();
    assert_eq!(header_version(dir.path()), 1);
    let v = open(dir.path(), PW);
    assert_eq!(originals(&v), photos(&["a", "b"]));
    assert_eq!(v.albums().unwrap().len(), 1);
    assert!(!v.is_read_only());
    drop(v);
    assert_eq!(header_version(dir.path()), 2);
    assert!(!dir.path().join("journal").exists());
    assert!(!dir.path().join("local/state.zeo").exists());
    // A second unlock and the recovery key open the migrated vault unchanged.
    assert_eq!(originals(&open(dir.path(), PW)), photos(&["a", "b"]));
    let r = Vault::unlock_recovery(dir.path(), RECOVERY_KEY, BOOT, NOW).unwrap();
    assert_eq!(originals(&r), photos(&["a", "b"]));
}

#[test]
fn v1_export_restores_into_an_empty_directory() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("vault");
    let outcome = Vault::import_from(
        &root,
        &fixture().join("v1.zenx"),
        ImportSecret::Password(PW.into()),
    )
    .unwrap();
    assert_eq!(outcome, ImportOutcome::Restored);
    let v = open(&root, PW);
    assert_eq!(originals(&v), photos(&["a", "b", "c"]));
    assert!(!v.is_read_only());
}

#[test]
fn v1_export_merges_into_the_migrated_vault() {
    let dir = v1_vault();
    let v = open(dir.path(), PW);
    let outcome = v
        .import_into(
            &fixture().join("v1.zenx"),
            ImportSecret::RecoveryKey(RECOVERY_KEY.into()),
        )
        .unwrap();
    assert!(matches!(outcome, ImportOutcome::Merged { added_objects, .. } if added_objects > 0));
    assert_eq!(originals(&v), photos(&["a", "b", "c"]));
    drop(v);
    let v = open(dir.path(), PW);
    assert_eq!(originals(&v), photos(&["a", "b", "c"]));
    assert!(!v.is_read_only());
}

#[test]
fn migrated_vault_is_replaced_from_the_v1_export() {
    let dir = v1_vault();
    let v = open(dir.path(), PW);
    v.replace_from_backup(
        PW,
        &fixture().join("v1.zenx"),
        ImportSecret::Password(PW.into()),
    )
    .unwrap();
    drop(v);
    let v = open(dir.path(), PW);
    assert_eq!(originals(&v), photos(&["a", "b", "c"]));
    assert!(!v.is_read_only());
}

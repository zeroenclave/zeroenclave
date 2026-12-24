//! Checks the committed vectors in test-vectors/ against the core.

use std::fs;
use std::path::Path;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::io::Cursor;
use zeroenclave_core::{
    add_vault_with, auth_key, create_v1_with, create_with, derive_master_key, duress_tag,
    export_header_with, free_inner_slot, free_seed, migrate, open_object, password_kek, pin_key,
    recovery_kek, set_duress, set_duress_v1, unlock, unlock_recovery, write_object_with,
    write_segment_with, AlbumKind, BioKey, Error, ItemKind, KdfParams, ObjectKind, RecoveryKey,
    SeededRandom, Segment, State, Store, UnlockOutcome, VaultHeader, VaultKey,
};
use zeroenclave_core::{intruder_open, Attempt};

fn load<T: for<'de> Deserialize<'de>>(file: &str) -> T {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../test-vectors")
        .join(file);
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn arr<const N: usize>(h: &str) -> [u8; N] {
    hex::decode(h).unwrap().try_into().unwrap()
}

#[derive(Deserialize)]
struct PinFile {
    cases: Vec<PinCase>,
}

#[derive(Deserialize)]
struct PinCase {
    name: String,
    se_secret: String,
    pin: String,
    vault_id: String,
    pin_key: String,
}

#[test]
fn pin_vectors() {
    let f: PinFile = load("pin.json");
    assert!(!f.cases.is_empty());
    for c in f.cases {
        let secret = BioKey::from_bytes_for_test_vectors(arr::<32>(&c.se_secret));
        let key = pin_key(&secret, &c.pin, &arr::<16>(&c.vault_id)).unwrap();
        assert_eq!(
            hex::encode(key.expose_for_test_vectors()),
            c.pin_key,
            "{}",
            c.name
        );
    }
}

#[derive(Deserialize)]
struct KdfFile {
    cases: Vec<KdfCase>,
}

#[derive(Deserialize)]
struct KdfCase {
    name: String,
    password_utf8_hex: String,
    salt: String,
    vault_id: String,
    m_kib: u32,
    t: u32,
    p: u8,
    master_key: String,
    password_kek: String,
    duress_tag: String,
    auth_key: String,
}

#[test]
fn kdf_vectors() {
    let f: KdfFile = load("kdf.json");
    assert!(!f.cases.is_empty());
    for c in f.cases {
        let password = String::from_utf8(hex::decode(&c.password_utf8_hex).unwrap()).unwrap();
        let salt = arr::<16>(&c.salt);
        let vault_id = arr::<16>(&c.vault_id);
        let params = KdfParams {
            m_kib: c.m_kib,
            t: c.t,
            p: c.p,
        };
        let mk = derive_master_key(&password, &salt, &params).unwrap();
        let hx = |b: &[u8; 32]| hex::encode(b);
        assert_eq!(hx(mk.expose_for_test_vectors()), c.master_key, "{}", c.name);
        let kek = password_kek(&mk, &vault_id);
        assert_eq!(
            hx(kek.expose_for_test_vectors()),
            c.password_kek,
            "{}",
            c.name
        );
        let tag = duress_tag(&mk, &vault_id);
        assert_eq!(
            hx(tag.expose_for_test_vectors()),
            c.duress_tag,
            "{}",
            c.name
        );
        let auth = auth_key(&mk, &vault_id);
        assert_eq!(hx(auth.expose_for_test_vectors()), c.auth_key, "{}", c.name);
    }
}

#[derive(Deserialize)]
struct RecoveryFile {
    cases: Vec<RecoveryCase>,
    lenient: Vec<Lenient>,
    invalid: Vec<Invalid>,
}

#[derive(Deserialize)]
struct RecoveryCase {
    name: String,
    recovery_key: String,
    vault_id: String,
    encoded: String,
    recovery_kek: String,
}

#[derive(Deserialize)]
struct Lenient {
    input: String,
    recovery_key: String,
}

#[derive(Deserialize)]
struct Invalid {
    input: String,
    error: String,
}

#[test]
fn recovery_vectors() {
    let f: RecoveryFile = load("recovery.json");
    assert!(!f.cases.is_empty() && !f.invalid.is_empty());
    for c in f.cases {
        let key = arr::<32>(&c.recovery_key);
        let vault_id = arr::<16>(&c.vault_id);
        let rk = RecoveryKey::from_bytes_for_test_vectors(key);
        assert_eq!(rk.encode().as_str(), c.encoded, "{}", c.name);
        let back = RecoveryKey::decode(&c.encoded).unwrap();
        assert_eq!(back.expose_for_test_vectors(), &key, "{}", c.name);
        let kek = recovery_kek(&rk, &vault_id);
        assert_eq!(
            hex::encode(kek.expose_for_test_vectors()),
            c.recovery_kek,
            "{}",
            c.name
        );
    }
    for l in f.lenient {
        let rk = RecoveryKey::decode(&l.input).unwrap();
        assert_eq!(rk.expose_for_test_vectors(), &arr::<32>(&l.recovery_key));
    }
    for i in f.invalid {
        let want = match i.error.as_str() {
            "format" => Error::RecoveryKeyFormat,
            "checksum" => Error::RecoveryKeyChecksum,
            other => panic!("unknown error kind {other}"),
        };
        assert_eq!(
            RecoveryKey::decode(&i.input).unwrap_err(),
            want,
            "{:?}",
            i.input
        );
    }
}

#[derive(Deserialize)]
struct HeaderFile {
    cases: Vec<HeaderCase>,
}

#[derive(Deserialize)]
struct HeaderCase {
    name: String,
    seed_utf8: String,
    password_utf8_hex: String,
    duress_password_utf8_hex: String,
    m_kib: u32,
    t: u32,
    p: u8,
    vault_key: String,
    recovery_key: String,
    header: String,
    header_with_duress: String,
}

#[test]
fn header_vectors() {
    let f: HeaderFile = load("header.json");
    assert!(!f.cases.is_empty());
    for c in f.cases {
        let utf8 = |h: &str| String::from_utf8(hex::decode(h).unwrap()).unwrap();
        let password = utf8(&c.password_utf8_hex);
        let duress = utf8(&c.duress_password_utf8_hex);
        let params = KdfParams {
            m_kib: c.m_kib,
            t: c.t,
            p: c.p,
        };
        let mut rng = SeededRandom::new(c.seed_utf8.as_bytes());
        let (header, vk, rk) = create_v1_with(&password, params, &mut rng).unwrap();
        assert_eq!(hex::encode(header.to_bytes()), c.header, "{}", c.name);
        assert_eq!(
            hex::encode(vk.expose_for_test_vectors()),
            c.vault_key,
            "{}",
            c.name
        );
        assert_eq!(rk.encode().as_str(), c.recovery_key, "{}", c.name);

        let parsed = VaultHeader::parse(&hex::decode(&c.header).unwrap()).unwrap();
        match unlock(&parsed, &password).unwrap() {
            UnlockOutcome::Open(k, slot) => {
                assert_eq!(slot, 0);
                assert_eq!(k.expose_for_test_vectors(), vk.expose_for_test_vectors())
            }
            other => panic!("{}: expected Open, got {other:?}", c.name),
        }
        let (k, _) = unlock_recovery(&parsed, &rk).unwrap();
        assert_eq!(k.expose_for_test_vectors(), vk.expose_for_test_vectors());

        let with = set_duress_v1(&header, &vk, &duress).unwrap();
        assert_eq!(
            hex::encode(with.to_bytes()),
            c.header_with_duress,
            "{}",
            c.name
        );
        let with = VaultHeader::parse(&with.to_bytes()).unwrap();
        assert!(matches!(
            unlock(&with, &duress).unwrap(),
            UnlockOutcome::Duress(_)
        ));
    }
}

#[derive(Deserialize)]
struct HeaderV2File {
    cases: Vec<HeaderV2Case>,
}

#[derive(Deserialize)]
struct HeaderV2Case {
    name: String,
    seed_utf8: String,
    inner_seed_utf8: String,
    inner2_seed_utf8: String,
    export_seed_utf8: String,
    password_utf8_hex: String,
    inner_password_utf8_hex: String,
    inner2_password_utf8_hex: String,
    duress_password_utf8_hex: String,
    m_kib: u32,
    t: u32,
    p: u8,
    vault_key: String,
    recovery_key: String,
    inner_vault_key: String,
    inner_recovery_key: String,
    inner2_vault_key: String,
    inner2_recovery_key: String,
    free_seeds: Vec<String>,
    header: String,
    header_with_inner: String,
    header_with_two_inners: String,
    header_with_inner_and_duress: String,
    export_header_inner: String,
    v1_header: String,
    v1_vault_key: String,
    migrated: String,
}

#[test]
fn header_v2_vectors() {
    let f: HeaderV2File = load("header-v2.json");
    assert!(!f.cases.is_empty());
    for c in f.cases {
        let utf8 = |h: &str| String::from_utf8(hex::decode(h).unwrap()).unwrap();
        let (pw, inner, duress) = (
            utf8(&c.password_utf8_hex),
            utf8(&c.inner_password_utf8_hex),
            utf8(&c.duress_password_utf8_hex),
        );
        let params = KdfParams {
            m_kib: c.m_kib,
            t: c.t,
            p: c.p,
        };
        let rng = |s: &str| SeededRandom::new(s.as_bytes());
        let (h, vk, rk) = create_with(&pw, params, &mut rng(&c.seed_utf8)).unwrap();
        assert_eq!(hex::encode(h.to_bytes()), c.header, "{}", c.name);
        assert_eq!(hex::encode(vk.expose_for_test_vectors()), c.vault_key);
        assert_eq!(rk.encode().as_str(), c.recovery_key);
        let (two, ivk, irk) =
            add_vault_with(&h, &vk, 1, &inner, &mut rng(&c.inner_seed_utf8)).unwrap();
        assert_eq!(
            hex::encode(two.to_bytes()),
            c.header_with_inner,
            "{}",
            c.name
        );
        assert_eq!(
            hex::encode(ivk.expose_for_test_vectors()),
            c.inner_vault_key
        );
        assert_eq!(irk.encode().as_str(), c.inner_recovery_key);
        let inner2 = utf8(&c.inner2_password_utf8_hex);
        let (three, ivk2, irk2) =
            add_vault_with(&two, &vk, 2, &inner2, &mut rng(&c.inner2_seed_utf8)).unwrap();
        assert_eq!(hex::encode(three.to_bytes()), c.header_with_two_inners);
        assert_eq!(
            hex::encode(ivk2.expose_for_test_vectors()),
            c.inner2_vault_key
        );
        assert_eq!(irk2.encode().as_str(), c.inner2_recovery_key);
        let seeds: Vec<String> = (1..8u8)
            .map(|i| hex::encode(*free_seed(&vk, h.vault_id(), i)))
            .collect();
        assert_eq!(seeds, c.free_seeds);
        assert_eq!(free_inner_slot(&h, &vk).unwrap(), Some(1));
        assert_eq!(free_inner_slot(&two, &vk).unwrap(), Some(2));
        assert_eq!(free_inner_slot(&three, &vk).unwrap(), None);
        let d = set_duress(&two, &vk, &duress).unwrap();
        assert_eq!(hex::encode(d.to_bytes()), c.header_with_inner_and_duress);
        let e = export_header_with(&d, &ivk, 1, &mut rng(&c.export_seed_utf8)).unwrap();
        assert_eq!(hex::encode(e.to_bytes()), c.export_header_inner);
        assert_eq!(free_inner_slot(&e, &ivk).unwrap(), Some(1));

        let parsed =
            VaultHeader::parse(&hex::decode(&c.header_with_inner_and_duress).unwrap()).unwrap();
        let opened = |h: &VaultHeader, p: &str| match unlock(h, p).unwrap() {
            UnlockOutcome::Open(k, slot) => (hex::encode(k.expose_for_test_vectors()), slot),
            other => panic!("{}: expected Open, got {other:?}", c.name),
        };
        assert_eq!(opened(&parsed, &pw), (c.vault_key.clone(), 0));
        assert_eq!(opened(&parsed, &inner), (c.inner_vault_key.clone(), 1));
        assert!(matches!(
            unlock(&parsed, &duress).unwrap(),
            UnlockOutcome::Duress(_)
        ));
        let (k, slot) = unlock_recovery(
            &parsed,
            &RecoveryKey::decode(&c.inner_recovery_key).unwrap(),
        )
        .unwrap();
        assert_eq!(
            (hex::encode(k.expose_for_test_vectors()), slot),
            (c.inner_vault_key.clone(), 1)
        );
        let ex = VaultHeader::parse(&hex::decode(&c.export_header_inner).unwrap()).unwrap();
        assert_eq!(opened(&ex, &inner), (c.inner_vault_key.clone(), 0));

        let v1 = VaultHeader::parse(&hex::decode(&c.v1_header).unwrap()).unwrap();
        let v1_vk = VaultKey::from_bytes_for_test_vectors(arr(&c.v1_vault_key));
        let m = migrate(&v1, &v1_vk).unwrap();
        assert_eq!(hex::encode(m.to_bytes()), c.migrated, "{}", c.name);
    }
}

#[derive(Deserialize)]
struct ObjectFile {
    cases: Vec<ObjectCase>,
    invalid: Vec<ObjectInvalid>,
}

#[derive(Deserialize)]
struct ObjectCase {
    name: String,
    seed_utf8: String,
    vault_key: String,
    vault_id: String,
    object_id: String,
    kind: u8,
    plaintext_len: usize,
    file_len: usize,
    header: String,
    body_first64: String,
    file_sha256: String,
}

#[derive(Deserialize)]
struct ObjectInvalid {
    name: String,
    case: String,
    truncate_to: Option<usize>,
    append_first_chunk: bool,
    xor_offset: Option<usize>,
    xor_value: Option<u8>,
    expect_vault_id: Option<String>,
    expect_object_id: Option<String>,
    error: String,
}

/// Plaintext rule: byte i is `i mod 251`.
fn rule_plaintext(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn build_object(c: &ObjectCase) -> Vec<u8> {
    assert_eq!(c.kind, 1);
    let vk = VaultKey::from_bytes_for_test_vectors(arr(&c.vault_key));
    let mut rng = SeededRandom::new(c.seed_utf8.as_bytes());
    let mut w = write_object_with(
        Vec::new(),
        &vk,
        arr(&c.vault_id),
        arr(&c.object_id),
        ObjectKind::Blob,
        &mut rng,
    )
    .unwrap();
    w.write_all(&rule_plaintext(c.plaintext_len)).unwrap();
    w.finish().unwrap()
}

#[test]
fn object_vectors() {
    let f: ObjectFile = load("object.json");
    assert!(!f.cases.is_empty());
    for c in &f.cases {
        let file = build_object(c);
        assert_eq!(file.len(), c.file_len, "{}", c.name);
        assert_eq!(hex::encode(&file[..111]), c.header, "{}", c.name);
        assert_eq!(
            hex::encode(&file[111..111 + 64.min(file.len() - 111)]),
            c.body_first64
        );
        assert_eq!(
            hex::encode(Sha256::digest(&file)),
            c.file_sha256,
            "{}",
            c.name
        );

        let vk = VaultKey::from_bytes_for_test_vectors(arr(&c.vault_key));
        let mut r = open_object(
            Cursor::new(file),
            &vk,
            arr(&c.vault_id),
            Some(arr(&c.object_id)),
        )
        .unwrap();
        assert_eq!(r.plaintext_len(), c.plaintext_len as u64, "{}", c.name);
        assert_eq!(r.read_all().unwrap(), rule_plaintext(c.plaintext_len));
    }

    assert!(!f.invalid.is_empty());
    for n in &f.invalid {
        let c = f.cases.iter().find(|c| c.name == n.case).unwrap();
        let mut file = build_object(c);
        if n.append_first_chunk {
            let first = file[111..111 + (1 << 20) + 16].to_vec();
            file.extend_from_slice(&first);
        }
        if let Some(t) = n.truncate_to {
            file.truncate(t);
        }
        if let (Some(o), Some(v)) = (n.xor_offset, n.xor_value) {
            file[o] ^= v;
        }
        let vk = VaultKey::from_bytes_for_test_vectors(arr(&c.vault_key));
        let vid = n.expect_vault_id.as_deref().map_or(arr(&c.vault_id), arr);
        let oid = n.expect_object_id.as_deref().map_or(arr(&c.object_id), arr);
        let err = open_object(Cursor::new(file), &vk, vid, Some(oid))
            .and_then(|mut r| r.read_all())
            .unwrap_err();
        let want = match n.error.as_str() {
            "format" => Error::ObjectFormat,
            "mismatch" => Error::ObjectMismatch,
            _ => Error::Corrupt,
        };
        assert_eq!(err, want, "{}", n.name);
    }
}

#[derive(Deserialize)]
struct JournalFile {
    chain: ChainCase,
    fold: FoldCase,
    documents: FoldCase,
    notes: FoldCase,
    note_names: Vec<NoteName>,
}

#[derive(Deserialize)]
struct NoteName {
    text: String,
    name: Option<String>,
}

#[derive(Deserialize)]
struct ChainCase {
    vault_key: String,
    vault_id: String,
    device: String,
    segments: Vec<ChainSegment>,
}

#[derive(Deserialize)]
struct ChainSegment {
    seq: u64,
    seed_utf8: String,
    prev: String,
    payload: String,
    file_len: usize,
    file_sha256: String,
}

#[derive(Deserialize)]
struct FoldCase {
    segments: Vec<FoldSegment>,
    live: Vec<serde_json::Value>,
    tombstones: Vec<String>,
    max_t: u64,
    #[serde(default)]
    albums: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct FoldSegment {
    payload: String,
}

#[test]
fn journal_chain_vectors() {
    let f: JournalFile = load("journal.json");
    let c = f.chain;
    let vk = VaultKey::from_bytes_for_test_vectors(arr(&c.vault_key));
    let (vault_id, device) = (arr::<16>(&c.vault_id), arr::<16>(&c.device));
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    assert_eq!(c.segments.len(), 2);
    for s in &c.segments {
        let payload = hex::decode(&s.payload).unwrap();
        let seg = Segment::decode(&payload).unwrap();
        assert_eq!(seg.encode().unwrap(), payload, "seq {}", s.seq);
        assert_eq!((seg.device, seg.seq), (device, s.seq));
        assert_eq!(hex::encode(seg.prev), s.prev);
        let mut rng = SeededRandom::new(s.seed_utf8.as_bytes());
        let (hash, id) = write_segment_with(
            &store, &vk, vault_id, device, s.seq, seg.prev, seg.ops, &mut rng,
        )
        .unwrap();
        assert_eq!(hex::encode(hash), s.file_sha256, "seq {}", s.seq);
        let file = fs::read(store.object_path(&id)).unwrap();
        assert_eq!(file.len(), s.file_len);
        assert_eq!(hex::encode(Sha256::digest(&file)), s.file_sha256);
    }
    let chain = zeroenclave_core::read_device_chain(&store, &vk, vault_id, device).unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(hex::encode(chain[1].prev), c.segments[0].file_sha256);
}

#[test]
fn journal_fold_vectors() {
    let f: JournalFile = load("journal.json");
    check_fold(f.fold);
}

#[test]
fn journal_document_vectors() {
    let f: JournalFile = load("journal.json");
    check_fold(f.documents);
}

#[test]
fn journal_note_vectors() {
    let f: JournalFile = load("journal.json");
    assert!(!f.notes.live.is_empty() && !f.note_names.is_empty());
    check_fold(f.notes);
    for c in f.note_names {
        assert_eq!(zeroenclave_core::note_name(&c.text), c.name, "{:?}", c.text);
    }
}

fn check_fold(f: FoldCase) {
    let segs: Vec<Segment> = f
        .segments
        .iter()
        .map(|s| Segment::decode(&hex::decode(&s.payload).unwrap()).unwrap())
        .collect();
    for (s, raw) in segs.iter().zip(&f.segments) {
        assert_eq!(hex::encode(s.encode().unwrap()), raw.payload);
    }
    // Input order must not matter.
    let state = State::fold(segs.iter().rev());
    assert_eq!(state, State::fold(segs.iter()));
    assert_eq!(state.max_t(), f.max_t);
    let live: Vec<_> = state.items().collect();
    assert_eq!(live.len(), f.live.len());
    for (it, want) in live.iter().zip(&f.live) {
        assert_eq!(hex::encode(it.id.0), want["item"].as_str().unwrap());
        let kind = match it.kind {
            ItemKind::Photo => "photo",
            ItemKind::Video => "video",
            ItemKind::Live => "live",
            ItemKind::Document => "document",
            ItemKind::Intruder => "intruder",
        };
        assert_eq!(kind, want["kind"].as_str().unwrap());
        for (role, id) in &it.objects {
            assert_eq!(hex::encode(id), want["objects"][role].as_str().unwrap());
        }
        assert_eq!(it.objects.len(), want["objects"].as_object().unwrap().len());
        let m = &it.meta;
        let got = serde_json::json!({
            "imported": m.imported,
            "filename": m.filename, "created": m.created, "mime": m.mime,
            "width": m.width, "height": m.height, "duration": m.duration, "size": m.size,
            "trashed": m.trashed, "pages": m.pages,
        });
        for (k, v) in got.as_object().unwrap() {
            assert_eq!(
                v,
                want["meta"].get(k).unwrap_or(&serde_json::Value::Null),
                "{k}"
            );
        }
    }
    for t in &f.tombstones {
        let id = zeroenclave_core::ItemId(arr(t));
        assert!(state.is_deleted(&id) && state.item(&id).is_none());
    }
    let albums: Vec<_> = state.albums().collect();
    assert_eq!(albums.len(), f.albums.len());
    for want in &f.albums {
        let id = zeroenclave_core::AlbumId(arr(want["album"].as_str().unwrap()));
        let a = state.album(&id).expect("album");
        let kind = match a.kind {
            AlbumKind::Photos => "photos",
            AlbumKind::Documents => "documents",
        };
        assert_eq!(kind, want["kind"].as_str().unwrap());
        assert_eq!(a.name, want["name"].as_str().unwrap());
        assert_eq!(
            state
                .folder_parent(&id)
                .map(|p| hex::encode(p.0))
                .as_deref(),
            want.get("parent").and_then(|p| p.as_str()),
            "parent of {}",
            a.name
        );
        assert_eq!(
            a.trashed,
            want.get("trashed").and_then(|t| t.as_u64()),
            "trashed of {}",
            a.name
        );
        let members: Vec<_> = state
            .album_members(&id)
            .unwrap()
            .iter()
            .map(|i| hex::encode(i.0))
            .collect();
        let mut expected: Vec<_> = want["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        expected.sort();
        assert_eq!(members, expected);
    }
}

#[derive(Deserialize)]
struct IntruderFile {
    vault_key: String,
    vault_id: String,
    key_file: String,
    photos: Vec<IntruderPhotoCase>,
    invalid: Vec<IntruderInvalid>,
}

#[derive(Deserialize)]
struct IntruderPhotoCase {
    name: String,
    at: u64,
    attempt: String,
    jpeg: String,
    file: String,
}

#[derive(Deserialize)]
struct IntruderInvalid {
    name: String,
    key_file: String,
    file: String,
}

#[test]
fn intruder_vectors() {
    let f: IntruderFile = load("intruder.json");
    let vk = VaultKey::from_bytes_for_test_vectors(arr::<32>(&f.vault_key));
    let vault_id = arr::<16>(&f.vault_id);
    let key = hex::decode(&f.key_file).unwrap();
    assert!(!f.photos.is_empty() && !f.invalid.is_empty());
    for c in f.photos {
        let p = intruder_open(&key, &vk, &vault_id, &hex::decode(&c.file).unwrap()).unwrap();
        assert_eq!(p.at_ms, c.at, "{}", c.name);
        assert_eq!(Some(p.attempt), Attempt::parse(&c.attempt), "{}", c.name);
        assert_eq!(hex::encode(p.jpeg.as_slice()), c.jpeg, "{}", c.name);
    }
    for c in f.invalid {
        let key = hex::decode(&c.key_file).unwrap();
        let file = hex::decode(&c.file).unwrap();
        assert!(
            intruder_open(&key, &vk, &vault_id, &file).is_err(),
            "{}",
            c.name
        );
    }
}

#[derive(Deserialize)]
struct LinkFile {
    vault_key: String,
    vault_id: String,
    base: String,
    unit_hashes: Vec<String>,
    merges: Vec<LinkMerge>,
    marker: LinkMarker,
    state: LinkStateVector,
    hellos: Vec<LinkHello>,
}

#[derive(Deserialize)]
struct LinkStateVector {
    device_key: String,
    device_id: String,
    cbor: String,
    file: String,
}

#[derive(Deserialize)]
struct LinkHello {
    t: u64,
    model: String,
    name: Option<String>,
    at_ms: u64,
    cbor: String,
}

#[derive(Deserialize)]
struct LinkMerge {
    name: String,
    local: String,
    remote: String,
    keyless: String,
    keyless_conflicts: Vec<usize>,
    keyed_slot0: String,
}

#[derive(Deserialize)]
struct LinkMarker {
    at_ms: u64,
    bytes: String,
}

#[test]
fn link_vectors() {
    use zeroenclave_core::link::{marker, merge};
    let f: LinkFile = load("link.json");
    let vk = VaultKey::from_bytes_for_test_vectors(arr(&f.vault_key));
    let vault_id: [u8; 16] = arr(&f.vault_id);
    let base = hex::decode(&f.base).unwrap();
    for (u, h) in f.unit_hashes.iter().enumerate() {
        assert_eq!(hex::encode(Sha256::digest(merge::unit(&base, u))), *h);
    }
    for m in &f.merges {
        let (l, r) = (
            hex::decode(&m.local).unwrap(),
            hex::decode(&m.remote).unwrap(),
        );
        let (keyless, conflicts) = merge::merge_for_vectors(&l, &base, &r, None).unwrap();
        assert_eq!(hex::encode(keyless), m.keyless, "{}", m.name);
        assert_eq!(conflicts, m.keyless_conflicts, "{}", m.name);
        let (keyed, _) = merge::merge_for_vectors(&l, &base, &r, Some((&vk, 0))).unwrap();
        assert_eq!(hex::encode(&keyed), m.keyed_slot0, "{}", m.name);
        // Every device reaches the same header, whichever side it is on.
        let (mirror, _) = merge::merge_for_vectors(&r, &base, &l, Some((&vk, 0))).unwrap();
        assert_eq!(mirror, keyed, "{}: symmetric", m.name);
        assert!(VaultHeader::parse(&keyed).is_ok());
    }
    let bytes = hex::decode(&f.marker.bytes).unwrap();
    assert_eq!(marker::verify(&bytes, &vk, &vault_id), Some(f.marker.at_ms));
    assert_eq!(marker::build(&vk, &vault_id, f.marker.at_ms), bytes);
    let st = &f.state;
    let sealed = zeroenclave_core::link::state::seal(
        &arr(&st.device_key),
        &arr(&st.device_id),
        &hex::decode(&st.cbor).unwrap(),
    );
    assert_eq!(hex::encode(sealed), st.file, "link state MAC");
    for h in &f.hellos {
        let cbor = zeroenclave_core::link::ops::device_hello_for_vectors(
            h.t,
            &h.model,
            h.name.as_deref(),
            h.at_ms,
        );
        assert_eq!(hex::encode(cbor), h.cbor, "device.hello {:?}", h.name);
    }
}

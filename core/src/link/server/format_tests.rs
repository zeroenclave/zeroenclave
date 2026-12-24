//! The container formats against the shared vectors (vault-format §10).

use std::collections::BTreeSet;

use serde_json::Value as J;

use super::format::*;
use super::keys::LinkKey;
use super::tests::{arr, hx, load, stream, Fixed};
use super::{HEADER_REGION, SLOT};
use crate::cbor::{self, Value};

fn sha(b: &[u8]) -> String {
    hex::encode(super::zelt::keys::sha256(&[b]))
}

fn key(v: &J) -> LinkKey {
    LinkKey::restore(arr(&v["lk"]))
}

/// Content of a test object, as in the generator.
fn object(id: &str, n: usize) -> Vec<u8> {
    stream(
        &[b"link-object".as_slice(), &hex::decode(id).unwrap()].concat(),
        n,
    )
}

/// Ops in the JSON notation of the vectors: byte strings as `{"hex": …}`.
fn value(v: &J) -> Value {
    match v {
        J::Null => Value::Null,
        J::String(s) => Value::text(s),
        J::Number(n) => Value::Uint(n.as_u64().unwrap()),
        J::Array(a) => Value::Array(a.iter().map(value).collect()),
        J::Object(m) if m.contains_key("hex") => Value::Bytes(hx(&m["hex"])),
        J::Object(m) => Value::Map(m.iter().map(|(k, v)| (Value::text(k), value(v))).collect()),
        J::Bool(b) => Value::Bool(*b),
    }
}

fn ops_bytes(v: &J) -> Vec<u8> {
    cbor::encode(&value(v)).unwrap()
}

fn same_slot(data: &[u8], want: &J) {
    assert_eq!(data.len() as u64, want["len"].as_u64().unwrap());
    assert_eq!(hex::encode(&data[..64]), want["first64"].as_str().unwrap());
    assert_eq!(sha(data), want["sha256"].as_str().unwrap());
}

#[test]
fn data_pack() {
    let v = load("server-pack.json");
    let (lk, c) = (key(&v), &v["case"]);
    let plain: Vec<u8> = c["extents"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|e| {
            object(
                e["object"].as_str().unwrap(),
                e["n"].as_u64().unwrap() as usize,
            )
        })
        .collect();
    let (slot, id) = (c["slot"].as_u64().unwrap(), arr(&c["pack_id"]));
    let mut rng = Fixed(hx(&c["nonce"]));
    let sealed = seal_pack(plain.clone(), PackKind::Data, slot, &id, &lk, &mut rng).unwrap();
    same_slot(&sealed, &c["slot_bytes"]);
    let opened = open_pack(&sealed, PackKind::Data, slot, &id, &lk).unwrap();
    assert_eq!(opened.len(), PACK_PLAIN);
    assert_eq!(sha(&opened), c["plaintext_sha256"].as_str().unwrap());
    assert_eq!(opened[..plain.len()], plain);
    for n in v["negative"].as_array().unwrap() {
        let kind = match n["kind"].as_u64() {
            Some(1) => PackKind::Data,
            _ => PackKind::Index,
        };
        let (slot, id) = (n["slot"].as_u64().unwrap(), arr(&n["pack_id"]));
        assert!(
            open_pack(&sealed, kind, slot, &id, &lk).is_none(),
            "{}",
            n["name"]
        );
    }
    assert!(open_pack(&sealed[1..], PackKind::Data, slot, &id, &lk).is_none());
    assert!(open_pack(&[], PackKind::Data, slot, &id, &lk).is_none());
    let big = vec![0; PACK_PLAIN + 1];
    assert!(seal_pack(big, PackKind::Data, slot, &id, &lk, &mut rng).is_err());
}

#[test]
fn header_records() {
    let v = load("server-header.json");
    let lk = key(&v);
    let mut regions = Vec::new();
    for r in v["records"].as_array().unwrap() {
        let (slot, region) = (r["slot"].as_u64().unwrap(), hx(&r["region_hex"]));
        assert_eq!(region.len(), HEADER_REGION);
        let (rec, plain) = Record::open(&region, slot, &lk).unwrap();
        assert_eq!(rec.seq, r["seq"].as_u64().unwrap());
        assert_eq!(rec.slot(), slot);
        assert_eq!(rec.encode().unwrap(), hx(&r["cbor"]));
        assert_eq!(rec.plain().unwrap(), plain);
        assert_eq!(sha(&plain), r["plaintext_sha256"].as_str().unwrap());
        let mut rng = Fixed(hx(&r["nonce"]));
        assert_eq!(Record::seal(&plain, slot, &lk, &mut rng).unwrap(), region);
        assert!(Record::open(&region, 1 - slot, &lk).is_none());
        assert!(Record::open(&region, slot, &LinkKey::restore([1; 32])).is_none());
        regions.push((rec, slot));
    }
    let newest = regions.iter().max_by_key(|(r, _)| r.seq).unwrap();
    assert_eq!(newest.1, v["current"]["slot"].as_u64().unwrap());

    // a record that names a slot twice, a header slot, or lies in the wrong place
    let reseal = |r: &Record, slot: u64| {
        let region = Record::seal(&r.plain().unwrap(), slot, &lk, &mut Fixed(vec![0; 24])).unwrap();
        Record::open(&region, slot, &lk)
    };
    let good = &regions[0].0;
    assert!(reseal(good, good.slot()).is_some());
    assert!(reseal(good, 1 - good.slot()).is_none());
    let taken = good.segs[0][0].slot;
    for slot in [0, 1, taken] {
        let mut bad = good.clone();
        bad.res.push(Reservation {
            dev: [1; 8],
            slots: [slot].into(),
            until: 1,
        });
        assert!(reseal(&bad, bad.slot()).is_none(), "slot {slot}");
    }
    let mut big = good.clone();
    big.tail = vec![Op::Del { id: [0; 16] }; 5000];
    assert!(big.plain().is_err());
}

#[test]
fn index() {
    let v = load("server-index.json");
    let segment_slots: BTreeSet<u64> = [8, 9].into();
    let mut lists = Vec::new();
    for l in v["segments"].as_array().unwrap().iter().chain([&v["tail"]]) {
        let bytes = hx(&l["cbor"]);
        assert_eq!(ops_bytes(&l["ops"]), bytes);
        let ops = decode_ops(&bytes).unwrap();
        assert_eq!(encode_ops(&ops).unwrap(), bytes);
        lists.push(ops);
    }
    let fold = |lists: &[Vec<Op>]| {
        let mut i = Index::default();
        for l in lists {
            i.apply(l, &segment_slots)?;
        }
        i.check(0, false).map(|()| i)
    };
    let i = fold(&lists).unwrap();
    let want = &v["folded"];
    assert_eq!(i.packs.len(), want["packs"].as_object().unwrap().len());
    for (slot, p) in want["packs"].as_object().unwrap() {
        let have = i.packs[&slot.parse::<u64>().unwrap()];
        assert_eq!(have, (arr(&p[0]), p[1].as_u64().unwrap()));
    }
    assert_eq!(i.objects.len(), want["objects"].as_object().unwrap().len());
    for (id, o) in want["objects"].as_object().unwrap() {
        let have = &i.objects[&<Id>::try_from(hex::decode(id).unwrap()).unwrap()];
        assert_eq!(have.size, o["n"].as_u64().unwrap());
        assert_eq!(have.modified, o["m"].as_u64().unwrap());
        let x: Vec<_> = have
            .extents
            .iter()
            .map(|e| (e.slot, e.off, e.len))
            .collect();
        let want: Vec<_> = o["x"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e[0].as_u64().unwrap(),
                    e[1].as_u64().unwrap(),
                    e[2].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(x, want);
    }
    // a checkpoint folds to the same index
    assert_eq!(fold(&[i.checkpoint()]).unwrap(), i);

    for bad in v["invalid"].as_array().unwrap() {
        let lists: crate::Result<Vec<_>> = bad["ops_lists"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| decode_ops(&ops_bytes(l)))
            .collect();
        assert!(lists.and_then(|l| fold(&l)).is_err(), "{}", bad["name"]);
    }

    let p = &v["index_pack"];
    let parts = split_segment(&lists[0]).unwrap();
    assert_eq!(parts.len(), 1);
    let sealed = seal_pack(
        parts[0].clone(),
        PackKind::Index,
        8,
        &arr(&p["pack_id"]),
        &key(&v),
        &mut Fixed(hx(&p["nonce"])),
    )
    .unwrap();
    assert_eq!(sealed.len(), SLOT);
    same_slot(&sealed, &p["slot_bytes"]);
    let plain = open_pack(&sealed, PackKind::Index, 8, &arr(&p["pack_id"]), &key(&v)).unwrap();
    assert_eq!(join_segment(&[plain]).unwrap(), lists[0]);
}

/// A segment larger than one pack.
#[test]
fn long_segments_are_split() {
    let ops: Vec<Op> = (0..420_000u32)
        .map(|i| {
            let mut id = [0; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            Op::Del { id }
        })
        .collect();
    let parts = split_segment(&ops).unwrap();
    assert_eq!(parts.len(), 2);
    assert_eq!(join_segment(&parts).unwrap(), ops);
    assert!(join_segment(&parts[..1]).is_err());
    assert!(join_segment(&[vec![0, 0]]).is_err());
}

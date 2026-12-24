//! Journal ops for Enclave Link (vault-format §9.2). They travel as ops unknown to the
//! index fold (`Op::Unknown`), so older readers and `State` skip them; this module writes
//! them and reads the facts back from the chains.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use crate::cbor::Value;
use crate::journal::{Chains, DeviceId, Op};

pub(crate) const SLOT_V: &str = "slot.v";
pub(crate) const VAULT_SEED: &str = "vault.seed";
pub(crate) const DEVICE_HELLO: &str = "device.hello";
pub(crate) const DURESS_SET: &str = "duress.set";

/// Device models reported in `device.hello`.
pub const MODELS: [&str; 3] = ["iPhone", "iPad", "Mac"];

/// Longest device name in `device.hello`, in characters.
pub const NAME_MAX_CHARS: usize = 64;

/// A name `device.hello` may carry: 1..=64 characters, no control characters, trimmed.
fn valid_name(name: &str) -> bool {
    let count = name.chars().count();
    (1..=NAME_MAX_CHARS).contains(&count)
        && !name.chars().any(char::is_control)
        && name.trim() == name
}

/// The user-assigned name as `device.hello` writes it: control characters dropped, trimmed,
/// cut to 64 characters; `None` if nothing is left.
pub fn clean_name(name: &str) -> Option<String> {
    let kept: String = name.chars().filter(|c| !c.is_control()).collect();
    let cut: String = kept.trim().chars().take(NAME_MAX_CHARS).collect();
    let cut = cut.trim_end().to_owned();
    valid_name(&cut).then_some(cut)
}

/// What a device said about itself in its latest `device.hello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Hello {
    pub model: String,
    pub name: Option<String>,
    pub at: u64,
}

/// `slot.v`: the vault sealed its unit with `hash`, replacing the units in `prev`.
pub(crate) fn slot_v(t: u64, slot: u8, hash: [u8; 32], prev: &[[u8; 32]]) -> Op {
    Op::Unknown(Value::map([
        ("op", Value::text(SLOT_V)),
        ("t", Value::Uint(t)),
        ("slot", Value::Uint(u64::from(slot))),
        ("hash", Value::bytes(&hash)),
        (
            "prev",
            Value::Array(prev.iter().map(|h| Value::bytes(h)).collect()),
        ),
    ]))
}

pub(crate) fn vault_seed(t: u64, seed: &[u8; 32]) -> Op {
    Op::Unknown(Value::map([
        ("op", Value::text(VAULT_SEED)),
        ("t", Value::Uint(t)),
        ("seed", Value::bytes(seed)),
    ]))
}

pub(crate) fn device_hello(t: u64, model: &str, name: Option<&str>, at_ms: u64) -> Op {
    Op::Unknown(match name {
        Some(name) => Value::map([
            ("op", Value::text(DEVICE_HELLO)),
            ("t", Value::Uint(t)),
            ("model", Value::text(model)),
            ("name", Value::text(name)),
            ("at", Value::Uint(at_ms)),
        ]),
        None => Value::map([
            ("op", Value::text(DEVICE_HELLO)),
            ("t", Value::Uint(t)),
            ("model", Value::text(model)),
            ("at", Value::Uint(at_ms)),
        ]),
    })
}

/// Canonical CBOR of a `device.hello` op, for the test vectors.
pub fn device_hello_for_vectors(t: u64, model: &str, name: Option<&str>, at_ms: u64) -> Vec<u8> {
    match device_hello(t, model, name, at_ms) {
        Op::Unknown(v) => crate::cbor::encode(&v).expect("op encodes"),
        _ => unreachable!("device.hello is an unknown op"),
    }
}

/// `purge` is the order sealed under the duress password (crypto §7.1); without it the duress
/// password destroys the vault on one device only.
pub(crate) fn duress_set(t: u64, on: bool, purge: Option<&[u8]>) -> Op {
    let mut map = vec![
        (Value::text("op"), Value::text(DURESS_SET)),
        (Value::text("t"), Value::Uint(t)),
        (Value::text("on"), Value::Bool(on)),
    ];
    if let Some(sealed) = purge {
        map.push((Value::text("purge"), Value::bytes(sealed)));
    }
    Op::Unknown(Value::Map(map))
}

/// `SHA-256` of a header unit (crypto §6.8.1).
pub(crate) fn unit_hash(unit: &[u8]) -> [u8; 32] {
    Sha256::digest(unit).into()
}

/// Order key of an op across devices: `(t, device, seq, index in segment)`.
type Pos = (u64, DeviceId, u64, usize);

/// One `slot.v`: its position, its hash and the hashes it replaced.
type SlotV = (Pos, [u8; 32], Vec<[u8; 32]>);

/// What the Link ops of one vault's journal say. Malformed Link ops are ignored.
#[derive(Debug, Default, Clone)]
pub(crate) struct Facts {
    /// Per slot: every `slot.v` in op order, with the hashes it replaced.
    slot_v: BTreeMap<u8, Vec<SlotV>>,
    pub seed: Option<[u8; 32]>,
    /// Latest `device.hello` per device.
    pub devices: BTreeMap<DeviceId, Hello>,
    /// Latest `duress.set`, if any.
    pub duress: Option<bool>,
    /// The sealed purge order of that `duress.set`.
    pub purge: Option<Vec<u8>>,
}

impl Facts {
    pub fn from_chains(chains: &Chains) -> Self {
        let mut ops: Vec<(Pos, &Value)> = Vec::new();
        for seg in chains.values().flatten() {
            for (i, op) in seg.ops.iter().enumerate() {
                if let Op::Unknown(v) = op {
                    let t = v.get("t").and_then(Value::as_u64).unwrap_or(0);
                    ops.push(((t, seg.device, seg.seq, i), v));
                }
            }
        }
        ops.sort_by_key(|(pos, _)| *pos);
        let mut f = Self::default();
        let mut seed_at: Option<Pos> = None;
        for (pos, v) in ops {
            match v.get("op").and_then(Value::as_str) {
                Some(SLOT_V) => {
                    let slot = v.get("slot").and_then(Value::as_u64);
                    let hash = v
                        .get("hash")
                        .and_then(Value::as_bytes)
                        .and_then(|b| <[u8; 32]>::try_from(b).ok());
                    let prev: Vec<[u8; 32]> = v
                        .get("prev")
                        .and_then(Value::as_array)
                        .unwrap_or_default()
                        .iter()
                        .filter_map(|p| p.as_bytes().and_then(|b| b.try_into().ok()))
                        .collect();
                    if let (Some(slot @ 0..=7), Some(hash)) = (slot, hash) {
                        f.slot_v
                            .entry(slot as u8)
                            .or_default()
                            .push((pos, hash, prev));
                    }
                }
                Some(VAULT_SEED) => {
                    let seed = v
                        .get("seed")
                        .and_then(Value::as_bytes)
                        .and_then(|b| <[u8; 32]>::try_from(b).ok());
                    if let Some(seed) = seed {
                        if seed_at.is_none_or(|p| p < pos) {
                            f.seed = Some(seed);
                            seed_at = Some(pos);
                        }
                    }
                }
                Some(DEVICE_HELLO) => {
                    let model = v.get("model").and_then(Value::as_str);
                    let at = v.get("at").and_then(Value::as_u64);
                    // An invalid name drops the name, not the op.
                    let name = v
                        .get("name")
                        .and_then(Value::as_str)
                        .filter(|n| valid_name(n))
                        .map(str::to_owned);
                    if let (Some(model), Some(at)) = (model, at) {
                        if MODELS.contains(&model) {
                            let hello = Hello {
                                model: model.to_owned(),
                                name,
                                at,
                            };
                            let e = f.devices.entry(pos.1).or_insert_with(|| hello.clone());
                            if at >= e.at {
                                *e = hello;
                            }
                        }
                    }
                }
                Some(DURESS_SET) => {
                    if let Some(Value::Bool(on)) = v.get("on") {
                        f.duress = Some(*on);
                        let sealed = v.get("purge").and_then(Value::as_bytes);
                        // another length: made by a version whose orders count no longer
                        let valid = |s: &&[u8]| *on && s.len() == crate::link::purge::SEALED_LEN;
                        f.purge = sealed.filter(valid).map(<[u8]>::to_vec);
                    }
                }
                _ => {}
            }
        }
        f
    }

    /// Hash of the latest `slot.v` for `slot`.
    pub fn latest(&self, slot: u8) -> Option<[u8; 32]> {
        self.slot_v.get(&slot)?.last().map(|(_, h, _)| *h)
    }

    /// True if some `slot.v` for `slot` replaced `hash` knowingly, i.e. lists it in `prev`
    /// (sync.md §4.6). Concurrent changes do not supersede each other.
    pub fn superseded(&self, slot: u8, hash: &[u8; 32]) -> bool {
        self.slot_v.get(&slot).is_some_and(|list| {
            list.iter()
                .any(|(_, h, prev)| h != hash && prev.contains(hash))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::Segment;

    fn seg(device: u8, seq: u64, ops: Vec<Op>) -> Segment {
        Segment {
            device: [device; 16],
            seq,
            prev: [0; 32],
            ops,
            hash: [seq as u8; 32],
        }
    }

    #[test]
    fn facts_follow_op_order() {
        let mut chains = Chains::new();
        chains.insert(
            [1; 16],
            vec![seg(
                1,
                0,
                vec![
                    slot_v(5, 0, [0xaa; 32], &[[0x99; 32]]),
                    vault_seed(5, &[7; 32]),
                    device_hello(6, "iPhone", None, 100),
                    duress_set(7, true, None),
                ],
            )],
        );
        chains.insert(
            [2; 16],
            vec![seg(
                2,
                0,
                vec![
                    slot_v(6, 0, [0xbb; 32], &[[0xaa; 32]]),
                    slot_v(6, 0, [0xcc; 32], &[[0x99; 32]]),
                    device_hello(6, "Toaster", None, 200),
                    duress_set(8, false, None),
                ],
            )],
        );
        let f = Facts::from_chains(&chains);
        assert_eq!(f.latest(0), Some([0xcc; 32]));
        assert!(f.superseded(0, &[0xaa; 32]));
        assert!(f.superseded(0, &[0x99; 32]));
        assert!(!f.superseded(0, &[0xbb; 32]), "concurrent with 0xcc");
        assert!(!f.superseded(0, &[0xcc; 32]));
        assert_eq!(f.seed, Some([7; 32]));
        assert_eq!(f.devices.len(), 1, "unknown models are ignored");
        assert_eq!(f.devices[&[1; 16]].model, "iPhone");
        assert_eq!(f.devices[&[1; 16]].at, 100);
        assert_eq!(f.devices[&[1; 16]].name, None);
        assert_eq!(f.duress, Some(false));
    }

    #[test]
    fn device_names_follow_the_latest_hello() {
        let raw_name = |t: u64, name: &str, at: u64| {
            Op::Unknown(Value::map([
                ("op", Value::text(DEVICE_HELLO)),
                ("t", Value::Uint(t)),
                ("model", Value::text("iPhone")),
                ("name", Value::text(name)),
                ("at", Value::Uint(at)),
            ]))
        };
        let mut chains = Chains::new();
        chains.insert(
            [1; 16],
            vec![seg(
                1,
                0,
                vec![
                    device_hello(1, "iPhone", Some("iPhone von Anna"), 10),
                    device_hello(2, "iPhone", Some("Annas iPhone"), 20),
                ],
            )],
        );
        chains.insert(
            [2; 16],
            vec![seg(
                2,
                0,
                vec![
                    device_hello(1, "iPad", Some("iPad"), 10),
                    raw_name(2, "bad\u{7}name", 20),
                ],
            )],
        );
        chains.insert(
            [3; 16],
            vec![seg(3, 0, vec![raw_name(1, &"x".repeat(65), 30)])],
        );
        let f = Facts::from_chains(&chains);
        assert_eq!(f.devices[&[1; 16]].name.as_deref(), Some("Annas iPhone"));
        // An invalid name drops the name, not the activity.
        assert_eq!(f.devices[&[2; 16]].name, None);
        assert_eq!(f.devices[&[2; 16]].at, 20);
        assert_eq!(f.devices[&[3; 16]].name, None);
        assert_eq!(f.devices[&[3; 16]].at, 30);
    }

    #[test]
    fn clean_name_keeps_what_the_op_allows() {
        assert_eq!(
            clean_name("  iPhone von Anna \n").as_deref(),
            Some("iPhone von Anna")
        );
        assert_eq!(clean_name("a\u{0}b").as_deref(), Some("ab"));
        assert_eq!(clean_name(" \t "), None);
        let long = "é".repeat(70);
        assert_eq!(
            clean_name(&long).map(|n| n.chars().count()),
            Some(NAME_MAX_CHARS)
        );
        assert_eq!(
            clean_name(&format!("{} x", "a".repeat(63))).as_deref(),
            Some(&*"a".repeat(63))
        );
    }

    #[test]
    fn link_ops_are_unknown_to_older_readers() {
        let s = seg(
            1,
            0,
            vec![
                slot_v(1, 2, [3; 32], &[]),
                device_hello(2, "iPad", Some("iPad von Anna"), 9),
            ],
        );
        let back = Segment::decode(&s.encode().unwrap()).unwrap();
        assert_eq!(back.encode().unwrap(), s.encode().unwrap());
        assert!(back.ops.iter().all(|op| matches!(op, Op::Unknown(_))));
        let state = crate::journal::State::fold([&back]);
        assert_eq!(state.max_t(), 2, "Link ops still advance the Lamport clock");
        assert_eq!(state.items().count(), 0);
    }
}

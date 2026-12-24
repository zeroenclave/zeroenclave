//! What lies in the container (vault-format §10): header record, packs and the index. Pure
//! functions; everything read from the server is checked before it is used.

use std::collections::{BTreeMap, BTreeSet};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::XChaCha20Poly1305;
use zeroize::Zeroizing;

use super::keys::LinkKey;
use super::{HEADER_LEN, HEADER_REGION, SLOT};
use crate::cbor::{self, Value};
use crate::rng::{self, RandomSource};
use crate::{Error, Result};

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
/// Plaintext of a pack.
pub const PACK_PLAIN: usize = SLOT - NONCE_LEN - TAG_LEN;
const RECORD_PLAIN: usize = HEADER_REGION - NONCE_LEN - TAG_LEN;
/// Largest encoded `tail` in a record; more goes into a segment.
pub const TAIL_MAX: usize = 24_576;
/// `ended.zes` (crypto §6.8.2).
const MARKER_LEN: usize = 62;
/// Smallest and largest object file (sync.md §5.1).
const OBJECT_MIN: u64 = 111 + 16;
const OBJECT_MAX: u64 = 64 << 30;

const HEADER_AD: &[u8] = b"zeroenclave v1 link-header";
const PACK_AD: &[u8] = b"zeroenclave v1 link-pack";

pub type Id = [u8; 16];
pub type DeviceTag = [u8; 8];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackKind {
    Data = 1,
    Index = 2,
}

/// `[slot, offset, length]`: a piece of an object in a data pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub slot: u64,
    pub off: u64,
    pub len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    pub size: u64,
    /// Server time of the commit, ms.
    pub modified: u64,
    pub extents: Vec<Extent>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    Pack {
        slot: u64,
        id: Id,
        gen: u64,
    },
    Free {
        slot: u64,
    },
    Put {
        id: Id,
        object: Object,
    },
    Del {
        id: Id,
    },
    Dev {
        tag: DeviceTag,
        model: String,
        name: Option<String>,
    },
}

/// One pack of an index segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PackRef {
    pub slot: u64,
    pub id: Id,
    pub gen: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation {
    pub dev: DeviceTag,
    pub slots: BTreeSet<u64>,
    pub until: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub dev: DeviceTag,
    pub until: u64,
    /// 1 compaction, 2 rotation.
    pub kind: u64,
}

/// The header record: the one place that says what is valid.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Record {
    pub seq: u64,
    pub gen: u64,
    /// The previous link key while a rotation runs.
    pub prev: Option<Zeroizing<[u8; 32]>>,
    pub vault_zev: Option<Vec<u8>>,
    /// `seq` of the write that last changed `vault_zev`.
    pub vault_seq: u64,
    pub end: Option<Vec<u8>>,
    pub segs: Vec<Vec<PackRef>>,
    pub tail: Vec<Op>,
    pub res: Vec<Reservation>,
    pub lease: Option<Lease>,
}

// MARK: CBOR

fn uint(v: Option<&Value>) -> Result<u64> {
    v.and_then(Value::as_u64).ok_or(Error::Cbor)
}

fn fixed<const N: usize>(v: Option<&Value>) -> Result<[u8; N]> {
    v.and_then(Value::as_bytes)
        .and_then(|b| b.try_into().ok())
        .ok_or(Error::Cbor)
}

fn items(v: Option<&Value>) -> Result<&[Value]> {
    v.and_then(Value::as_array).ok_or(Error::Cbor)
}

fn tuple<const N: usize>(v: &Value) -> Result<&[Value; N]> {
    v.as_array()
        .and_then(|a| a.try_into().ok())
        .ok_or(Error::Cbor)
}

impl Op {
    fn to_value(&self) -> Value {
        match self {
            Op::Pack { slot, id, gen } => Value::map([
                ("op", Value::text("pack")),
                ("s", Value::Uint(*slot)),
                ("p", Value::bytes(id)),
                ("g", Value::Uint(*gen)),
            ]),
            Op::Free { slot } => {
                Value::map([("op", Value::text("free")), ("s", Value::Uint(*slot))])
            }
            Op::Put { id, object } => {
                let x = object.extents.iter().map(|e| {
                    Value::Array(vec![
                        Value::Uint(e.slot),
                        Value::Uint(e.off),
                        Value::Uint(e.len),
                    ])
                });
                Value::map([
                    ("op", Value::text("put")),
                    ("i", Value::bytes(id)),
                    ("n", Value::Uint(object.size)),
                    ("m", Value::Uint(object.modified)),
                    ("x", Value::Array(x.collect())),
                ])
            }
            Op::Del { id } => Value::map([("op", Value::text("del")), ("i", Value::bytes(id))]),
            Op::Dev { tag, model, name } => Value::map([
                ("op", Value::text("dev")),
                ("d", Value::bytes(tag)),
                ("k", Value::text(model)),
                ("name", name.as_deref().map_or(Value::Null, Value::text)),
            ]),
        }
    }

    fn from_value(v: &Value) -> Result<Self> {
        let slot = || uint(v.get("s"));
        Ok(match v.get("op").and_then(Value::as_str) {
            Some("pack") => Op::Pack {
                slot: slot()?,
                id: fixed(v.get("p"))?,
                gen: uint(v.get("g"))?,
            },
            Some("free") => Op::Free { slot: slot()? },
            Some("put") => {
                let extent = |e: &Value| {
                    let [slot, off, len] = tuple::<3>(e)?;
                    Ok(Extent {
                        slot: uint(Some(slot))?,
                        off: uint(Some(off))?,
                        len: uint(Some(len))?,
                    })
                };
                Op::Put {
                    id: fixed(v.get("i"))?,
                    object: Object {
                        size: uint(v.get("n"))?,
                        modified: uint(v.get("m"))?,
                        extents: items(v.get("x"))?
                            .iter()
                            .map(extent)
                            .collect::<Result<_>>()?,
                    },
                }
            }
            Some("del") => Op::Del {
                id: fixed(v.get("i"))?,
            },
            Some("dev") => Op::Dev {
                tag: fixed(v.get("d"))?,
                model: v
                    .get("k")
                    .and_then(Value::as_str)
                    .ok_or(Error::Cbor)?
                    .to_owned(),
                name: match v.get("name") {
                    Some(Value::Text(n)) => Some(n.clone()),
                    Some(Value::Null) => None,
                    _ => return Err(Error::Cbor),
                },
            },
            // The index must be understood completely before anything is written.
            _ => return Err(Error::Cbor),
        })
    }
}

/// A list of ops as one CBOR array: `tail`, or a segment.
pub fn encode_ops(ops: &[Op]) -> Result<Vec<u8>> {
    cbor::encode(&Value::Array(ops.iter().map(Op::to_value).collect()))
}

pub fn decode_ops(bytes: &[u8]) -> Result<Vec<Op>> {
    items(Some(&cbor::decode(bytes)?))?
        .iter()
        .map(Op::from_value)
        .collect()
}

impl Record {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let opt = |b: Option<&[u8]>| b.map_or(Value::Null, Value::bytes);
        let seg = |s: &Vec<PackRef>| {
            let packs = s.iter().map(|p| {
                Value::Array(vec![
                    Value::Uint(p.slot),
                    Value::bytes(&p.id),
                    Value::Uint(p.gen),
                ])
            });
            Value::Array(packs.collect())
        };
        let res = |r: &Reservation| {
            Value::Array(vec![
                Value::bytes(&r.dev),
                Value::Array(r.slots.iter().map(|s| Value::Uint(*s)).collect()),
                Value::Uint(r.until),
            ])
        };
        cbor::encode(&Value::map([
            ("v", Value::Uint(1)),
            ("seq", Value::Uint(self.seq)),
            ("gen", Value::Uint(self.gen)),
            ("prev", opt(self.prev.as_ref().map(|p| &p[..]))),
            ("vh", opt(self.vault_zev.as_deref())),
            ("vhs", Value::Uint(self.vault_seq)),
            ("end", opt(self.end.as_deref())),
            ("segs", Value::Array(self.segs.iter().map(seg).collect())),
            (
                "tail",
                Value::Array(self.tail.iter().map(Op::to_value).collect()),
            ),
            ("res", Value::Array(self.res.iter().map(res).collect())),
            (
                "lease",
                self.lease.as_ref().map_or(Value::Null, |l| {
                    Value::Array(vec![
                        Value::bytes(&l.dev),
                        Value::Uint(l.until),
                        Value::Uint(l.kind),
                    ])
                }),
            ),
        ]))
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let v = cbor::decode(bytes)?;
        if uint(v.get("v"))? != 1 {
            return Err(Error::Cbor);
        }
        let opt = |k: &str, len: usize| match v.get(k) {
            Some(Value::Null) => Ok(None),
            Some(Value::Bytes(b)) if b.len() == len => Ok(Some(b.clone())),
            _ => Err(Error::Cbor),
        };
        let pack = |p: &Value| {
            let [slot, id, gen] = tuple::<3>(p)?;
            Ok(PackRef {
                slot: uint(Some(slot))?,
                id: fixed(Some(id))?,
                gen: uint(Some(gen))?,
            })
        };
        let res = |r: &Value| {
            let [dev, slots, until] = tuple::<3>(r)?;
            let list = items(Some(slots))?;
            let slots: BTreeSet<u64> = list.iter().map(|s| uint(Some(s))).collect::<Result<_>>()?;
            if slots.len() != list.len() {
                return Err(Error::Cbor);
            }
            Ok(Reservation {
                dev: fixed(Some(dev))?,
                slots,
                until: uint(Some(until))?,
            })
        };
        let r = Self {
            seq: uint(v.get("seq"))?,
            gen: uint(v.get("gen"))?,
            prev: match opt("prev", 32)?.map(Zeroizing::new) {
                Some(p) => Some(Zeroizing::new(
                    p.as_slice().try_into().map_err(|_| Error::Cbor)?,
                )),
                None => None,
            },
            vault_zev: opt("vh", HEADER_LEN)?,
            vault_seq: uint(v.get("vhs"))?,
            end: opt("end", MARKER_LEN)?,
            segs: items(v.get("segs"))?
                .iter()
                .map(|s| items(Some(s))?.iter().map(pack).collect::<Result<_>>())
                .collect::<Result<_>>()?,
            tail: items(v.get("tail"))?
                .iter()
                .map(Op::from_value)
                .collect::<Result<_>>()?,
            res: items(v.get("res"))?
                .iter()
                .map(res)
                .collect::<Result<_>>()?,
            lease: match v.get("lease") {
                Some(Value::Null) => None,
                Some(l) => {
                    let [dev, until, kind] = tuple::<3>(l)?;
                    Some(Lease {
                        dev: fixed(Some(dev))?,
                        until: uint(Some(until))?,
                        kind: uint(Some(kind))?,
                    })
                }
                None => return Err(Error::Cbor),
            },
        };
        let mut seen = BTreeSet::new();
        let named = r.segs.iter().flatten().map(|p| p.slot);
        let named = named.chain(r.res.iter().flat_map(|r| r.slots.iter().copied()));
        for s in named {
            if s < 2 || !seen.insert(s) {
                return Err(Error::Cbor);
            }
        }
        if r.seq == 0 {
            return Err(Error::Cbor);
        }
        Ok(r)
    }

    /// Slot the record lies in.
    pub fn slot(&self) -> u64 {
        self.seq % 2
    }

    /// Slots of the index segments.
    pub fn segment_slots(&self) -> BTreeSet<u64> {
        self.segs.iter().flatten().map(|p| p.slot).collect()
    }

    /// Plaintext of the header region; fails if the record has grown too large.
    pub fn plain(&self) -> Result<Vec<u8>> {
        let body = self.encode()?;
        if body.len() > RECORD_PLAIN - 4 {
            return Err(Error::TooLarge);
        }
        let mut out = Vec::with_capacity(RECORD_PLAIN);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&body);
        out.resize(RECORD_PLAIN, 0);
        Ok(out)
    }

    /// The header region to write for a plaintext of `plain`.
    pub fn seal(
        plain: &[u8],
        slot: u64,
        key: &LinkKey,
        rng: &mut impl RandomSource,
    ) -> Result<Vec<u8>> {
        seal(&key.header_key(), &header_ad(slot), plain, rng)
    }

    /// Record and plaintext of a header region; `None` if it is not a valid record of this slot.
    pub fn open(region: &[u8], slot: u64, key: &LinkKey) -> Option<(Self, Vec<u8>)> {
        let plain = open(&key.header_key(), &header_ad(slot), region)?;
        let body = unframe(&plain)?;
        let r = Self::decode(body).ok().filter(|r| r.slot() == slot)?;
        Some((r, plain))
    }
}

fn unframe(plain: &[u8]) -> Option<&[u8]> {
    let (len, rest) = plain.split_first_chunk::<4>()?;
    rest.get(..u32::from_be_bytes(*len) as usize)
}

// MARK: Encryption

fn header_ad(slot: u64) -> Vec<u8> {
    [HEADER_AD, &[slot as u8]].concat()
}

fn pack_ad(kind: PackKind, slot: u64, id: &Id) -> Vec<u8> {
    [PACK_AD, &[kind as u8], &(slot as u32).to_be_bytes(), id].concat()
}

fn seal(key: &[u8; 32], aad: &[u8], msg: &[u8], rng: &mut impl RandomSource) -> Result<Vec<u8>> {
    let nonce = rng::array::<NONCE_LEN>(rng)?;
    let sealed = XChaCha20Poly1305::new(key.into())
        .encrypt((&nonce).into(), Payload { msg, aad })
        .map_err(|_| Error::Crypto)?;
    let mut out = Vec::with_capacity(NONCE_LEN + sealed.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

fn open(key: &[u8; 32], aad: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let (nonce, msg) = data.split_first_chunk::<NONCE_LEN>()?;
    XChaCha20Poly1305::new(key.into())
        .decrypt(nonce.into(), Payload { msg, aad })
        .ok()
}

/// A whole slot for a pack of `plain`, filled up with zeros.
pub fn seal_pack(
    mut plain: Vec<u8>,
    kind: PackKind,
    slot: u64,
    id: &Id,
    key: &LinkKey,
    rng: &mut impl RandomSource,
) -> Result<Vec<u8>> {
    if plain.len() > PACK_PLAIN || u32::try_from(slot).is_err() {
        return Err(Error::TooLarge);
    }
    plain.resize(PACK_PLAIN, 0);
    seal(&key.pack_key(id), &pack_ad(kind, slot, id), &plain, rng)
}

/// Plaintext of a pack; `None` if it is not the pack that the index names.
pub fn open_pack(
    data: &[u8],
    kind: PackKind,
    slot: u64,
    id: &Id,
    key: &LinkKey,
) -> Option<Vec<u8>> {
    if u32::try_from(slot).is_err() {
        return None;
    }
    open(&key.pack_key(id), &pack_ad(kind, slot, id), data)
}

/// Plaintexts of the index packs for one segment.
pub fn split_segment(ops: &[Op]) -> Result<Vec<Vec<u8>>> {
    let bytes = encode_ops(ops)?;
    let part = |p: &[u8]| [&(p.len() as u32).to_be_bytes(), p].concat();
    Ok(bytes.chunks(PACK_PLAIN - 4).map(part).collect())
}

/// Ops of a segment from its packs' plaintexts.
pub fn join_segment(packs: &[Vec<u8>]) -> Result<Vec<Op>> {
    let mut bytes = Vec::new();
    for p in packs {
        bytes.extend_from_slice(unframe(p).ok_or(Error::Cbor)?);
    }
    decode_ops(&bytes)
}

// MARK: Index

/// What the segments and the tail add up to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Index {
    /// Data packs: slot to pack id and key generation.
    pub packs: BTreeMap<u64, (Id, u64)>,
    pub objects: BTreeMap<Id, Object>,
    pub devices: BTreeMap<DeviceTag, (String, Option<String>)>,
}

impl Index {
    /// `segment_slots` are taken by the index itself.
    pub fn apply(&mut self, ops: &[Op], segment_slots: &BTreeSet<u64>) -> Result<()> {
        for op in ops {
            match op {
                Op::Pack { slot, id, gen } => {
                    let free = *slot >= 2 && !segment_slots.contains(slot);
                    if !free || self.packs.insert(*slot, (*id, *gen)).is_some() {
                        return Err(Error::Corrupt);
                    }
                }
                Op::Free { slot } => {
                    self.packs.remove(slot).ok_or(Error::Corrupt)?;
                }
                Op::Put { id, object } => {
                    self.objects.insert(*id, object.clone());
                }
                Op::Del { id } => {
                    self.objects.remove(id);
                }
                Op::Dev { tag, model, name } => {
                    self.devices.insert(*tag, (model.clone(), name.clone()));
                }
            }
        }
        Ok(())
    }

    /// The final check of vault-format §10.5.
    pub fn check(&self, gen: u64, rotating: bool) -> Result<()> {
        let bad = Err(Error::Corrupt);
        let gen_ok = |g: u64| g == gen || rotating && g + 1 == gen;
        if !self.packs.values().all(|(_, g)| gen_ok(*g)) {
            return bad;
        }
        let mut extents = Vec::new();
        for o in self.objects.values() {
            let mut size = 0u64;
            for e in &o.extents {
                let end = e.off.checked_add(e.len);
                let inside = end.is_some_and(|end| end <= PACK_PLAIN as u64);
                if e.len == 0 || !inside || !self.packs.contains_key(&e.slot) {
                    return bad;
                }
                size = size.saturating_add(e.len);
                extents.push((e.slot, e.off, e.len));
            }
            if size != o.size || !(OBJECT_MIN..=OBJECT_MAX).contains(&size) {
                return bad;
            }
        }
        extents.sort_unstable();
        let overlap = |w: &[(u64, u64, u64)]| w[0].0 == w[1].0 && w[0].1 + w[0].2 > w[1].1;
        if extents.windows(2).any(overlap) {
            return bad;
        }
        Ok(())
    }

    /// Bytes in use per data pack.
    pub fn live(&self) -> BTreeMap<u64, u64> {
        let mut live: BTreeMap<u64, u64> = self.packs.keys().map(|s| (*s, 0)).collect();
        for e in self.objects.values().flat_map(|o| &o.extents) {
            *live.entry(e.slot).or_default() += e.len;
        }
        live
    }

    /// The same index as one segment.
    pub fn checkpoint(&self) -> Vec<Op> {
        let packs = self.packs.iter().map(|(slot, (id, gen))| Op::Pack {
            slot: *slot,
            id: *id,
            gen: *gen,
        });
        let objects = self.objects.iter().map(|(id, o)| Op::Put {
            id: *id,
            object: o.clone(),
        });
        let devices = self.devices.iter().map(|(tag, (model, name))| Op::Dev {
            tag: *tag,
            model: model.clone(),
            name: name.clone(),
        });
        packs.chain(objects).chain(devices).collect()
    }
}

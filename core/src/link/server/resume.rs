//! What an interrupted upload had reached (sync.md §12.5): packs that are on the server and that no
//! record names yet. A hint only: the server's slot versions decide whether a pack is still there.

use std::collections::BTreeMap;
use std::path::Path;

use hmac::{Hmac, Mac};
use sha2::Sha256;

use super::format::{DeviceTag, Extent, Id};
use crate::cbor::{self, Value};

const MAC_LEN: usize = 32;

/// A pack of this device: its id, and the slot version while the index does not name it yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Pack {
    pub id: Id,
    pub version: Option<[u8; 16]>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Resume {
    pub packs: BTreeMap<u64, Pack>,
    /// Objects with the pieces that are in `packs`, from their start.
    pub objects: BTreeMap<Id, Vec<Extent>>,
}

impl Resume {
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    /// Adds objects with their pieces up to the first one that is in no pack.
    pub fn add<'a>(
        &mut self,
        objects: impl Iterator<Item = (Id, &'a [Extent])>,
        packs: &BTreeMap<u64, Pack>,
    ) {
        for (id, extents) in objects {
            let there = extents.iter().take_while(|e| packs.contains_key(&e.slot));
            let there: Vec<Extent> = there.cloned().collect();
            if there.is_empty() {
                continue;
            }
            for e in &there {
                self.packs.insert(e.slot, packs[&e.slot]);
            }
            self.objects.insert(id, there);
        }
    }

    /// Takes an object out; its packs stay until `tidy`.
    pub fn take(&mut self, id: &Id) -> Option<Vec<Extent>> {
        self.objects.remove(id)
    }

    /// Forgets packs that no object needs.
    pub fn tidy(&mut self) {
        let objects = &self.objects;
        let needed = |slot: &u64| objects.values().flatten().any(|e| e.slot == *slot);
        self.packs.retain(|slot, _| needed(slot));
    }

    fn mac(key: &[u8; 32], tag: &DeviceTag, body: &[u8]) -> Hmac<Sha256> {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any key length");
        m.update(b"zeroenclave v1 link-upload");
        m.update(tag);
        m.update(body);
        m
    }

    /// Best effort: without the file an upload starts over after the app was ended.
    pub fn save(&self, path: &Path, key: &[u8; 32], tag: &DeviceTag) {
        if self.is_empty() {
            let _ = std::fs::remove_file(path);
            return;
        }
        let packs = self.packs.iter().map(|(slot, p)| {
            let version = p.version.map_or(Value::Null, |v| Value::bytes(&v));
            Value::Array(vec![Value::Uint(*slot), Value::bytes(&p.id), version])
        });
        let objects = self.objects.iter().map(|(id, extents)| {
            let extents = extents.iter().map(|e| {
                Value::Array(vec![
                    Value::Uint(e.slot),
                    Value::Uint(e.off),
                    Value::Uint(e.len),
                ])
            });
            Value::Array(vec![Value::bytes(id), Value::Array(extents.collect())])
        });
        let body = Value::Array(vec![
            Value::Array(packs.collect()),
            Value::Array(objects.collect()),
        ]);
        let Ok(mut out) = cbor::encode(&body) else {
            return;
        };
        let sum = Self::mac(key, tag, &out).finalize().into_bytes();
        out.extend_from_slice(&sum);
        let tmp = path.with_extension("new");
        if std::fs::write(&tmp, out).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }

    pub fn load(path: &Path, key: &[u8; 32], tag: &DeviceTag) -> Self {
        Self::read(path, key, tag).unwrap_or_default()
    }

    fn read(path: &Path, key: &[u8; 32], tag: &DeviceTag) -> Option<Self> {
        let data = std::fs::read(path).ok()?;
        let (body, sum) = data.split_at_checked(data.len().checked_sub(MAC_LEN)?)?;
        Self::mac(key, tag, body).verify_slice(sum).ok()?;
        let v = cbor::decode(body).ok()?;
        let [packs, objects] = v.as_array()? else {
            return None;
        };
        let mut out = Self::default();
        for p in packs.as_array()? {
            let [slot, id, version] = p.as_array()? else {
                return None;
            };
            let version = match version {
                Value::Null => None,
                v => Some(v.as_bytes()?.try_into().ok()?),
            };
            let id = id.as_bytes()?.try_into().ok()?;
            out.packs.insert(slot.as_u64()?, Pack { id, version });
        }
        for o in objects.as_array()? {
            let [id, extents] = o.as_array()? else {
                return None;
            };
            let mut list = Vec::new();
            for e in extents.as_array()? {
                let [slot, off, len] = e.as_array()? else {
                    return None;
                };
                list.push(Extent {
                    slot: slot.as_u64()?,
                    off: off.as_u64()?,
                    len: len.as_u64()?,
                });
            }
            out.objects.insert(id.as_bytes()?.try_into().ok()?, list);
        }
        Some(out)
    }
}

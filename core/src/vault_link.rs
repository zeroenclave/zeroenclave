//! Vault side of Enclave Link (sync.md, vault-format §9): reload during a pass, the object
//! classes for the delete rules, the keyed header merge, devices and the end marker.

use super::*;
use crate::link::marker;
use crate::link::merge::{self, Hist, Key, Merged};
use crate::link::ops::{self as lops, Facts};

/// `device.hello` is written at most once per device and day.
const HELLO_EVERY_MS: u64 = 24 * 60 * 60 * 1000;

/// Object classes of the open vault (sync.md §6.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinkView {
    pub slot: u8,
    pub keep: BTreeSet<[u8; 16]>,
    pub gone: BTreeSet<[u8; 16]>,
    pub orphan: BTreeSet<[u8; 16]>,
    pub foreign: BTreeSet<[u8; 16]>,
    /// Main vault only: every Inner Enclave slot holds its filler.
    pub main_all_free: bool,
}

/// A device that wrote `device.hello` into the open vault's journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkDevice {
    pub device: [u8; 16],
    pub model: String,
    /// The name the user gave the device, if the platform hands it out.
    pub name: Option<String>,
    pub last_active_ms: u64,
    pub this_device: bool,
}

fn item_objects(ops: &[Op], out: &mut BTreeSet<[u8; 16]>) {
    for op in ops {
        if let Op::ItemAdd { objects, .. } = op {
            out.extend(objects.values().copied());
        }
    }
}

/// Unlock through the held-back remote header (sync.md §4.4): password only, no duress.
pub(super) fn candidate_unlock(
    store: &Store,
    password: &str,
) -> Result<Option<(VaultKey, u8, VaultHeader)>> {
    let Some(cand) = link_state::read(store).and_then(|s| s.cand) else {
        return Ok(None);
    };
    let Ok(cand) = VaultHeader::parse(&cand) else {
        return Ok(None);
    };
    Ok(match header::unlock(&cand, password)? {
        UnlockOutcome::Open(vk, slot) => Some((vk, slot, cand)),
        _ => None,
    })
}

/// Like `candidate_unlock` with the recovery key.
pub(super) fn candidate_unlock_recovery(
    store: &Store,
    rk: &RecoveryKey,
) -> Option<(VaultKey, u8, VaultHeader)> {
    let cand = link_state::read(store).and_then(|s| s.cand)?;
    let cand = VaultHeader::parse(&cand).ok()?;
    let (vk, slot) = header::unlock_recovery(&cand, rk).ok()?;
    Some((vk, slot, cand))
}

impl Vault {
    /// Opens with a key found in the candidate header: the local header is used if its slot
    /// still verifies, else the candidate (in memory only). A candidate whose unit is
    /// superseded in the journal counts as a wrong secret (sync.md §4.6).
    pub(super) fn open_candidate(
        store: Store,
        local: VaultHeader,
        found: (VaultKey, u8, VaultHeader),
        sweep_age: Duration,
        clock: Option<(u64, u64)>,
    ) -> Result<Option<Vault>> {
        let (vk, slot, cand) = found;
        let header = if local.slot_verifies(&vk, slot) {
            local
        } else {
            cand.clone()
        };
        let v = Self::open_with_key(store, header, vk, slot, sweep_age, clock)?;
        let replayed = v.with(|i| {
            let facts = Facts::from_chains(&i.chains);
            let u = merge::unit(&cand.to_bytes(), usize::from(slot));
            Ok(facts.superseded(slot, &lops::unit_hash(&u)))
        })?;
        if replayed {
            v.lock();
            return Ok(None);
        }
        // The key that opened the candidate has checked its version of this slot: the local
        // header takes it, so it knows the secret just typed (sync.md §4.4). Other units still
        // wait for a pass.
        v.with_mut(|i| {
            let s = usize::from(slot);
            let local = read_header(&i.store)?.to_bytes();
            let theirs = merge::unit(&cand.to_bytes(), s);
            if merge::same_vault(&local, &cand.to_bytes()) && merge::unit(&local, s) != theirs {
                let h = VaultHeader::parse(&merge::with_unit(&local, s, &theirs))?;
                if h.slot_verifies(&i.vk, slot) {
                    i.write_header(h)?;
                }
            }
            Ok(())
        })?;
        Ok(Some(v))
    }

    /// The link key from an entry block of this vault's server, after another device has changed
    /// it (sync.md §12.8). `None`: the block belongs to another vault.
    pub fn link_key_from(
        &self,
        entry: &[u8],
        server_pk: &[u8; 32],
    ) -> Result<Option<crate::link::server::keys::LinkKey>> {
        self.with(|i| {
            i.main_only()?;
            Ok(crate::link::server::keys::LinkKey::open_entry(
                entry, &i.vk, server_pk,
            ))
        })
    }

    /// The entry block for the user's own server: this header, and the link key sealed so that
    /// only the main vault's password or recovery key opens it (crypto §6.9.2).
    pub fn link_entry(
        &self,
        key: &crate::link::server::keys::LinkKey,
        server_pk: &[u8; 32],
    ) -> Result<Vec<u8>> {
        self.with(|i| {
            i.main_only()?;
            key.seal_entry(&i.header.to_bytes(), &i.vk, server_pk)
        })
    }

    /// True if the device holds a newer version of the open slot, sealed by this vault, that the
    /// journal says replaced the local one: the secret just typed is an old one (sync.md §4.4).
    /// The local header stays until a pass adopts the new version, so without this check an old
    /// password would still open a locked device after a change elsewhere.
    pub(super) fn link_outdated(&self) -> Result<bool> {
        self.with(|i| {
            let Some(cand) = link_state::read(&i.store).and_then(|s| s.cand) else {
                return Ok(false);
            };
            let local = i.header.to_bytes();
            if !merge::same_vault(&local, &cand) {
                return Ok(false);
            }
            let s = usize::from(i.slot);
            let (mine, theirs) = (merge::unit(&local, s), merge::unit(&cand, s));
            if mine == theirs
                || !merge::verifies(&merge::with_unit(&local, s, &theirs), &i.vk, i.slot)
            {
                return Ok(false);
            }
            let facts = Facts::from_chains(&i.chains);
            Ok(facts.superseded(i.slot, &lops::unit_hash(&mine)))
        })
    }

    pub fn vault_id(&self) -> Result<[u8; 16]> {
        self.with(|i| Ok(i.vault_id()))
    }

    /// Scans pool objects that arrived during a pass, refolds and stores the state
    /// (vault-format §9.3). Returns true if the journal changed. A segment under this
    /// device's id that this device did not write means the id is cloned: a new one is
    /// drawn for later writes (sync.md §9).
    pub(crate) fn link_reload(&self) -> Result<bool> {
        self.with(|i| {
            let vault_id = i.vault_id();
            let mut skip = referenced_objects(&i.state);
            skip.extend(i.segments.iter().copied());
            skip.extend(i.foreign.iter().copied());
            skip.extend(i.own_blobs.iter().copied());
            let (segs, foreign, blobs) = jrnl::scan_pool(&i.store, &i.vk, vault_id, &skip, true)?;
            i.foreign.extend(foreign);
            i.own_blobs.extend(blobs);
            if segs.is_empty() {
                return Ok(false);
            }
            let mut cloned = false;
            let mut all: Vec<Segment> = i.chains.values().flatten().cloned().collect();
            all.append(&mut i.pending);
            for (id, seg) in segs {
                cloned |= seg.device == i.device;
                i.segments.insert(id);
                all.push(seg);
            }
            let (chains, pending) = jrnl::build_chains_tolerant(all);
            let duress_before = Facts::from_chains(&i.chains).duress;
            let duress_after = Facts::from_chains(&chains).duress;
            if i.slot == MAIN_SLOT && duress_after != duress_before {
                // Set or disabled on another device (vault-format §9.2).
                i.duress_enabled = duress_after == Some(true);
            }
            i.chains = chains;
            i.pending = pending;
            i.store_purge();
            i.state = State::fold(i.chains.values().flatten());
            if cloned {
                // The link state is bound to the device id: seal it again under the new one.
                let link = link_state::read(&i.store);
                i.device = crate::local::rotate_device_id(&i.store)?;
                if let Some(s) = link {
                    link_state::write(&i.store, &s)?;
                }
            }
            if !i.read_only {
                i.persist_local();
            }
            Ok(true)
        })
    }

    /// Object classes for the delete and heal rules (sync.md §6.1).
    pub fn link_view(&self) -> Result<LinkView> {
        self.with(|i| {
            let mut keep = referenced_objects(&i.state);
            keep.extend(i.segments.iter().copied());
            // Blobs named by segments that are not folded yet stay.
            item_objects(
                &i.pending
                    .iter()
                    .flat_map(|s| s.ops.clone())
                    .collect::<Vec<_>>(),
                &mut keep,
            );
            let mut ever = BTreeSet::new();
            for seg in i.chains.values().flatten() {
                item_objects(&seg.ops, &mut ever);
            }
            let gone: BTreeSet<_> = ever.difference(&keep).copied().collect();
            let orphan = i
                .own_blobs
                .iter()
                .filter(|id| !keep.contains(*id) && !gone.contains(*id))
                .copied()
                .collect();
            let main_all_free = i.slot == MAIN_SLOT
                && (1..header::SLOT_COUNT as u8).all(|u| i.header.slot_is_free(&i.vk, u));
            Ok(LinkView {
                slot: i.slot,
                keep,
                gone,
                orphan,
                foreign: i.foreign.clone(),
                main_all_free,
            })
        })
    }

    /// Keyed header merge (sync.md §4.3): merges into the on-disk header, writes it, records
    /// `slot.v` for a sealed own unit and locks the vault if it was deleted elsewhere.
    pub(crate) fn link_merge(
        &self,
        base: Option<&[u8]>,
        remotes: &[&[u8]],
        hist: &mut Hist,
    ) -> Result<Merged> {
        let mut g = self.guard();
        let i = g.as_mut().ok_or(Error::Locked)?;
        let local = read_header(&i.store)?.to_bytes();
        let facts = Facts::from_chains(&i.chains);
        let key = Key {
            vk: &i.vk,
            slot: i.slot,
            facts: &facts,
        };
        let m = merge::merge(&local, base, remotes, hist, Some(&key))?;
        if m.header != local {
            let h = VaultHeader::parse(&m.header)?;
            i.store.write_atomic(&i.store.header_path(), |f| {
                f.write_all(&m.header).map_err(|_| Error::Io)
            })?;
            if h.slot_verifies(&i.vk, i.slot) {
                i.header = h;
            }
        }
        if m.own_lost {
            *g = None;
            return Ok(m);
        }
        if let (Some((_, prev)), false) = (&m.sealed, i.read_only) {
            i.record_slot(prev.clone(), None);
        }
        Ok(m)
    }

    /// Writes `device.hello` for this device if the last one is older than a day or says
    /// another model or name. `name` is the user-assigned device name, cleaned first.
    pub fn link_hello(&self, model: &str, name: Option<&str>, now_ms: u64) -> Result<()> {
        if !lops::MODELS.contains(&model) {
            return Err(Error::InvalidInput);
        }
        let name = name.and_then(lops::clean_name);
        self.with_mut(|i| {
            let facts = Facts::from_chains(&i.chains);
            if facts.devices.get(&i.device).is_some_and(|h| {
                h.model == model && h.name == name && h.at.saturating_add(HELLO_EVERY_MS) > now_ms
            }) {
                return Ok(());
            }
            let t = next_t(&i.state);
            i.append(vec![lops::device_hello(t, model, name.as_deref(), now_ms)])
        })
    }

    /// Devices of the open vault's journal, this device first, then by last activity.
    pub fn link_devices(&self) -> Result<Vec<LinkDevice>> {
        self.with(|i| {
            let facts = Facts::from_chains(&i.chains);
            let mut out: Vec<LinkDevice> = facts
                .devices
                .iter()
                .map(|(d, h)| LinkDevice {
                    device: *d,
                    model: h.model.clone(),
                    name: h.name.clone(),
                    last_active_ms: h.at,
                    this_device: *d == i.device,
                })
                .collect();
            out.sort_by_key(|d| (!d.this_device, std::cmp::Reverse(d.last_active_ms)));
            Ok(out)
        })
    }

    /// End marker for "turn off everywhere" (crypto §6.8.2); main vault only.
    pub(crate) fn link_marker(&self, now_ms: u64) -> Result<Vec<u8>> {
        self.with(|i| {
            i.main_only()?;
            Ok(marker::build(&i.vk, &i.vault_id(), now_ms))
        })
    }

    /// True if `bytes` is a valid end marker of this file set; main vault only.
    pub(crate) fn link_check_marker(&self, bytes: &[u8]) -> Result<bool> {
        self.with(|i| {
            i.main_only()?;
            Ok(marker::verify(bytes, &i.vk, &i.vault_id()).is_some())
        })
    }

    /// The key that checks purge orders (crypto §7.1); main vault only.
    pub(crate) fn link_purge_key(&self) -> Result<[u8; 32]> {
        self.with(|i| {
            i.main_only()?;
            Ok(crate::link::purge::check_value(&i.vk, &i.vault_id()))
        })
    }

    /// The current header bytes of the open vault.
    pub(crate) fn link_header(&self) -> Result<Vec<u8>> {
        self.with(|i| Ok(i.header.to_bytes()))
    }
}

/// Op of a re-encrypted item: `adopt.src {item, src}` (vault-format §9.2), so an interrupted
/// "add its contents" resumes without duplicates.
const ADOPT_SRC: &str = "adopt.src";
/// Read size when re-encrypting.
const ADOPT_CHUNK: u64 = 4 << 20;

fn adopt_src(t: u64, item: ItemId, src: ItemId) -> Op {
    Op::Unknown(Value::map([
        ("op", Value::text(ADOPT_SRC)),
        ("t", Value::Uint(t)),
        ("item", Value::bytes(&item.0)),
        ("src", Value::bytes(&src.0)),
    ]))
}

/// Source items already re-encrypted into this journal.
fn adopted(chains: &Chains) -> BTreeSet<ItemId> {
    chains
        .values()
        .flatten()
        .flat_map(|s| &s.ops)
        .filter_map(|op| match op {
            Op::Unknown(v) if v.get("op").and_then(Value::as_str) == Some(ADOPT_SRC) => v
                .get("src")
                .and_then(Value::as_bytes)
                .and_then(|b| <[u8; 16]>::try_from(b).ok())
                .map(ItemId),
            _ => None,
        })
        .collect()
}

impl Vault {
    /// "Add its contents" (sync.md §8.3): re-encrypts every item of this main vault into
    /// `target` through the normal import path, with new item and object ids and new data
    /// keys. Albums and folders keep their ids, so view-lock codes stay valid; memberships,
    /// trash state and intruder photos come along. Resumable: each item is committed in one
    /// segment together with `adopt.src`. `progress` gets `(items done, items total)`.
    pub fn link_adopt_into(
        &self,
        target: &Vault,
        mut progress: impl FnMut(u64, u64),
    ) -> Result<()> {
        let (items, albums) = self.with(|i| {
            i.main_only()?;
            let albums: Vec<_> = i.state.albums().cloned().collect();
            let items: Vec<_> = i
                .state
                .items()
                .map(|it| {
                    let member_of: Vec<AlbumId> = albums
                        .iter()
                        .filter(|a| {
                            i.state
                                .album_members(&a.id)
                                .is_some_and(|m| m.contains(&it.id))
                        })
                        .map(|a| a.id)
                        .collect();
                    (it.clone(), member_of)
                })
                .collect();
            Ok((items, albums))
        })?;
        // Albums first, under their own ids; existing ones are left alone.
        target.with_mut(|t| {
            let mut ops = Vec::new();
            let mut next = next_t(&t.state);
            for a in &albums {
                if t.state.album(&a.id).is_some() {
                    continue;
                }
                ops.push(Op::AlbumAdd {
                    t: next,
                    album: a.id,
                    name: a.name.clone(),
                    kind: a.kind,
                    parent: a.parent,
                });
                for (field, value) in [
                    ("trashed", a.trashed.map(Value::Uint)),
                    ("show_in_all", a.show_in_all.map(Value::Bool)),
                    ("pin", a.pin.as_deref().map(Value::bytes)),
                ] {
                    if let Some(value) = value {
                        ops.push(Op::AlbumSet {
                            t: next,
                            album: a.id,
                            field: field.to_owned(),
                            value,
                        });
                    }
                }
                next += 1;
            }
            if ops.is_empty() {
                Ok(())
            } else {
                t.append(ops)
            }
        })?;
        let done = target.with(|t| Ok(adopted(&t.chains)))?;
        let total = items.len() as u64;
        let mut count = done.len() as u64;
        progress(count.min(total), total);
        for (item, member_of) in items {
            if done.contains(&item.id) {
                continue;
            }
            let mut session = target.begin_import(item.kind, item.meta.clone())?;
            for (role, object) in &item.objects {
                let Some(role) = ObjectRole::parse(role) else {
                    continue;
                };
                let mut reader = self.open_object(*object)?;
                let mut writer = session.add_object(role)?;
                let len = reader.plaintext_len();
                let mut at = 0;
                while at < len {
                    let n = ADOPT_CHUNK.min(len - at);
                    writer.write(&reader.read_range(at, n)?)?;
                    at += n;
                }
                writer.finish()?;
            }
            session.commit_with(|t, id| {
                let mut ops = vec![adopt_src(t, id, item.id)];
                ops.extend(member_of.iter().map(|album| Op::AlbumPut {
                    t,
                    album: *album,
                    item: id,
                }));
                ops
            })?;
            count += 1;
            progress(count, total);
        }
        Ok(())
    }
}

impl ImportSession {
    /// `commit` with further ops in the same segment; `extra` gets the timestamp of the
    /// `item.add` plus one and the new item id.
    fn commit_with(self, extra: impl FnOnce(u64, ItemId) -> Vec<Op>) -> Result<ItemId> {
        let finished = lock_finished(&self.objects).clone();
        with_weak_mut(&self.vault, |i| {
            if !finished.iter().any(|(r, _)| *r == ObjectRole::Original) {
                return Err(Error::InvalidInput);
            }
            let item = ItemId(rng::array::<16>(&mut OsRandom)?);
            let objects = finished
                .iter()
                .map(|(r, o)| (r.as_str().to_owned(), *o))
                .collect();
            let t = next_t(&i.state);
            let mut ops = vec![Op::ItemAdd {
                t,
                item,
                kind: self.kind,
                objects,
                meta: self.meta.clone(),
            }];
            ops.extend(extra(t + 1, item));
            i.append(ops)?;
            Ok(item)
        })
    }
}

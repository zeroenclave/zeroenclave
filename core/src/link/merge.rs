//! Header merge for Enclave Link (sync.md §4): a keyless three-way merge per header unit,
//! and the resolution of conflicts with the key of the open vault (crypto §6.8.1).

use std::collections::BTreeMap;

use crate::error::{Error, Result};
use crate::header::{VaultHeader, MAIN_SLOT, SLOT_COUNT};
use crate::keys::VaultKey;
use crate::link::ops::{unit_hash, Facts};

pub const HEADER_LEN: usize = 1299;
const PREFIX_LEN: usize = 51;
const SLOT_LEN: usize = 152;
const DURESS_AT: usize = HEADER_LEN - 32;
const WRAP: usize = 60;
/// Number of slot units `S0..S7`; the prefix is checked separately.
pub const UNITS: usize = SLOT_COUNT;

/// Superseded local versions per unit, newest first (sync.md §2 `hist`).
pub type Hist = BTreeMap<u8, Vec<Vec<u8>>>;
const HIST_MAX: usize = 4;

/// Bytes of unit `u`: slot `u`, for `u = 0` followed by the duress tag.
pub fn unit(h: &[u8], u: usize) -> Vec<u8> {
    let at = PREFIX_LEN + SLOT_LEN * u;
    let mut v = h[at..at + SLOT_LEN].to_vec();
    if u == 0 {
        v.extend_from_slice(&h[DURESS_AT..]);
    }
    v
}

fn set_unit(h: &mut [u8], u: usize, b: &[u8]) {
    let at = PREFIX_LEN + SLOT_LEN * u;
    h[at..at + SLOT_LEN].copy_from_slice(&b[..SLOT_LEN]);
    if u == 0 {
        h[DURESS_AT..].copy_from_slice(&b[SLOT_LEN..]);
    }
}

/// True if both are v2 headers of the same file set (same prefix, sync.md §4.1).
pub fn same_vault(a: &[u8], b: &[u8]) -> bool {
    a.len() == HEADER_LEN && b.len() == HEADER_LEN && a[..PREFIX_LEN] == b[..PREFIX_LEN]
}

fn check(h: &[u8]) -> Result<()> {
    if h.len() == HEADER_LEN && h[4..6] == [0, 2] {
        Ok(())
    } else {
        Err(Error::HeaderFormat)
    }
}

/// Notices for the open vault (sync.md §4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Notice {
    PasswordChangedElsewhere,
    RecoveryKeyLost,
    VaultDeleted,
}

/// The open vault's key for resolving conflicts.
pub(crate) struct Key<'a> {
    pub vk: &'a VaultKey,
    pub slot: u8,
    pub facts: &'a Facts,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Merged {
    /// The merged header, to be written locally.
    pub header: Vec<u8>,
    /// New base where all sides agree; units still in conflict keep the old base.
    pub base: Vec<u8>,
    /// Units still in conflict.
    pub conflicts: Vec<usize>,
    pub notices: Vec<Notice>,
    /// Hash of the own unit to record as `slot.v`, and the hashes it replaces.
    pub sealed: Option<([u8; 32], Vec<[u8; 32]>)>,
    /// The own slot was taken over by a foreign version: the vault was deleted elsewhere.
    pub own_lost: bool,
    /// Units changed remotely that no key here can check. They stay as they are in `header`;
    /// the remote header is kept as candidate for the lock screen (sync.md §4.4).
    pub held: Vec<usize>,
    /// What to upload: `header`, with the remote version of every held unit, so a change this
    /// device cannot judge is neither taken over nor undone.
    pub upload: Vec<u8>,
}

fn push_hist(hist: &mut Hist, u: usize, v: Vec<u8>) {
    let list = hist.entry(u as u8).or_default();
    if !list.contains(&v) {
        list.insert(0, v);
        list.truncate(HIST_MAX);
    }
}

pub(crate) fn verifies(h: &[u8], vk: &VaultKey, slot: u8) -> bool {
    VaultHeader::parse(h).is_ok_and(|p| p.slot_verifies(vk, slot))
}

/// `h` with unit `u` replaced by `v`.
pub(crate) fn with_unit(h: &[u8], u: usize, v: &[u8]) -> Vec<u8> {
    let mut out = h.to_vec();
    set_unit(&mut out, u, v);
    out
}

/// Three-way merge of one field; on a real conflict the larger value wins (sync.md §4.3).
fn field<'a>(l: &'a [u8], r: &'a [u8], b: Option<&[u8]>) -> &'a [u8] {
    if l == r || b == Some(r) {
        l
    } else if b == Some(l) {
        r
    } else {
        l.max(r)
    }
}

/// Fine merge of the own unit `s` from verified versions; resealed with `vk`.
fn fine_merge(
    cur: &[u8],
    s: usize,
    l: &[u8],
    r: &[u8],
    b: Option<&[u8]>,
    vk: &VaultKey,
) -> Result<Vec<u8>> {
    let mut fields = Vec::with_capacity(l.len());
    let ranges: &[core::ops::Range<usize>] = if s == 0 {
        &[0..WRAP, WRAP..2 * WRAP, SLOT_LEN..SLOT_LEN + 32]
    } else {
        &[0..WRAP, WRAP..2 * WRAP]
    };
    let mut out = l.to_vec();
    for range in ranges {
        let f = field(
            &l[range.clone()],
            &r[range.clone()],
            b.map(|b| &b[range.clone()]),
        );
        fields.push((range.clone(), f.to_vec()));
    }
    for (range, f) in fields {
        out[range].copy_from_slice(&f);
    }
    let sealed = VaultHeader::parse(&with_unit(cur, s, &out))?.resealed(vk, s as u8)?;
    Ok(unit(&sealed.to_bytes(), s))
}

/// Merges `remotes` (current version first, then conflict versions) into `local` against
/// `base` (sync.md §4.2) and, with `key`, resolves what the open vault can judge (§4.3,
/// §4.6). Replaced local units go to `hist`. Fails with `DifferentVault` if a prefix differs.
pub(crate) fn merge(
    local: &[u8],
    base: Option<&[u8]>,
    remotes: &[&[u8]],
    hist: &mut Hist,
    key: Option<&Key<'_>>,
) -> Result<Merged> {
    check(local)?;
    for r in remotes {
        check(r)?;
        if !same_vault(local, r) {
            return Err(Error::DifferentVault);
        }
    }
    // Without a base (reconnect, sync.md §8.1) the remote unit wins; the all-zero base
    // below never matches a real unit.
    let no_base = !matches!(base, Some(b) if same_vault(local, b));
    let base: Vec<u8> = match base {
        Some(b) if same_vault(local, b) => b.to_vec(),
        _ => {
            let mut b = local.to_vec();
            for u in 0..UNITS {
                set_unit(&mut b, u, &vec![0; unit(local, u).len()]);
            }
            b
        }
    };
    let own = key.map(|k| usize::from(k.slot));
    // The units a key here can check: its own, and with the main vault's key the others but
    // slot 0. Anything else from the remote is held back, never written (sync.md §4.2).
    let judges = |u: usize| match key {
        Some(k) => u == usize::from(k.slot) || (k.slot == MAIN_SLOT && u != 0),
        None => false,
    };
    let mut held: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    let mut cur = local.to_vec();
    let mut new_base = base.clone();
    let mut open: BTreeMap<usize, Vec<Vec<u8>>> = BTreeMap::new();
    let mut own_lost = false;
    let mut notices = Vec::new();

    for (n, r) in remotes.iter().enumerate() {
        for u in 0..UNITS {
            let (l, rv, b) = (unit(&cur, u), unit(r, u), unit(&base, u));
            if l == rv {
                if n == 0 {
                    set_unit(&mut new_base, u, &l);
                }
                continue;
            }
            // The open vault judges remote versions of its own unit first (§4.3, §4.6).
            if let (Some(k), Some(s)) = (key, own) {
                if u == s && rv != b {
                    if !verifies(&with_unit(&cur, u, &rv), k.vk, k.slot) {
                        // The main vault is never deleted elsewhere: a main slot this key did
                        // not seal is damage or an attack. The own version stays and goes up.
                        if s == usize::from(MAIN_SLOT) {
                            if n == 0 {
                                set_unit(&mut new_base, u, &l);
                            }
                            continue;
                        }
                        // Not sealed by this vault: deleted or replaced elsewhere.
                        push_hist(hist, u, l);
                        set_unit(&mut cur, u, &rv);
                        own_lost = true;
                        continue;
                    }
                    if k.facts.superseded(k.slot, &unit_hash(&rv)) {
                        continue;
                    }
                }
            }
            if (l == b || no_base) && !judges(u) {
                if n == 0 {
                    held.insert(u, rv.to_vec());
                }
                continue;
            }
            if l == b || no_base {
                push_hist(hist, u, l);
                set_unit(&mut cur, u, &rv);
                if n == 0 {
                    set_unit(&mut new_base, u, &rv);
                }
            } else if rv != b {
                open.entry(u).or_default().push(rv);
            }
        }
    }

    let mut sealed = None;
    // Own-unit versions this merge looked at; a new seal replaces them.
    let mut seen: Vec<[u8; 32]> = Vec::new();
    if let Some(k) = key {
        let s = usize::from(k.slot);
        seen.push(unit_hash(&unit(local, s)));
        for r in remotes {
            let rv = unit(r, s);
            if verifies(&with_unit(local, s, &rv), k.vk, k.slot) {
                seen.push(unit_hash(&rv));
            }
        }
    }
    if let Some(k) = key {
        let s = usize::from(k.slot);
        // Conflicts the open vault can judge.
        for (u, versions) in std::mem::take(&mut open) {
            let mut left = Vec::new();
            for rv in versions {
                let l = unit(&cur, u);
                let b = unit(&base, u);
                if u == s && !own_lost {
                    let b_ok = verifies(&with_unit(&cur, u, &b), k.vk, k.slot);
                    let merged = fine_merge(&cur, u, &l, &rv, b_ok.then_some(&b[..]), k.vk)?;
                    if merged != l {
                        push_hist(hist, u, l);
                        set_unit(&mut cur, u, &merged);
                    }
                } else if k.slot == MAIN_SLOT && u != 0 {
                    let free = |v: &[u8]| {
                        VaultHeader::parse(&with_unit(&cur, u, v))
                            .is_ok_and(|h| h.slot_is_free(k.vk, u as u8))
                    };
                    let win = if free(&l) {
                        l.clone()
                    } else if free(&rv) {
                        rv.clone()
                    } else {
                        l.clone().max(rv.clone())
                    };
                    if win != l {
                        push_hist(hist, u, l);
                        set_unit(&mut cur, u, &win);
                    }
                } else {
                    left.push(rv);
                }
            }
            if !left.is_empty() {
                open.insert(u, left);
            }
        }
        // A replayed version taken over without a key is undone (§4.6).
        if !own_lost {
            let l = unit(&cur, s);
            if k.facts.superseded(k.slot, &unit_hash(&l)) {
                let restore = hist.get(&k.slot).and_then(|list| {
                    list.iter()
                        .find(|v| {
                            !k.facts.superseded(k.slot, &unit_hash(v))
                                && verifies(&with_unit(&cur, s, v), k.vk, k.slot)
                        })
                        .cloned()
                });
                if let Some(v) = restore {
                    set_unit(&mut cur, s, &v);
                }
            }
            let before = unit(local, s);
            let after = unit(&cur, s);
            if after != before {
                if before[..WRAP] != after[..WRAP] {
                    notices.push(Notice::PasswordChangedElsewhere);
                }
                let b = unit(&base, s);
                if before[WRAP..2 * WRAP] != b[WRAP..2 * WRAP]
                    && after[WRAP..2 * WRAP] != before[WRAP..2 * WRAP]
                {
                    notices.push(Notice::RecoveryKeyLost);
                }
            }
            // Every own unit the journal does not name as latest gets a `slot.v`.
            let h = unit_hash(&after);
            if k.facts.latest(k.slot) != Some(h) {
                seen.retain(|x| *x != h);
                seen.sort_unstable();
                seen.dedup();
                sealed = Some((h, seen));
            }
        } else {
            notices.push(Notice::VaultDeleted);
        }
    }
    let mut upload = cur.clone();
    for (u, rv) in &held {
        set_unit(&mut upload, *u, rv);
    }
    Ok(Merged {
        header: cur,
        base: new_base,
        conflicts: open.into_keys().collect(),
        notices,
        sealed,
        own_lost,
        held: held.into_keys().collect(),
        upload,
    })
}

/// Test vectors (sync.md §11): one merge against `base` with an empty journal.
#[cfg(feature = "test-vectors")]
pub fn merge_for_vectors(
    local: &[u8],
    base: &[u8],
    remote: &[u8],
    key: Option<(&VaultKey, u8)>,
) -> Result<(Vec<u8>, Vec<usize>)> {
    let facts = Facts::default();
    let k = key.map(|(vk, slot)| Key {
        vk,
        slot,
        facts: &facts,
    });
    let m = merge(local, Some(base), &[remote], &mut Hist::new(), k.as_ref())?;
    Ok((m.header, m.conflicts))
}

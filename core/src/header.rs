//! Vault header v2 (vault-format §3.2, crypto §6.7): eight slot pairs, one per vault, in a
//! header of fixed size. Slot 0 is the main vault, slots 1 and 2 the Inner Enclaves. Unused
//! slots hold fillers only the main vault can recognise (crypto §6.7.1). v1 headers are still
//! parsed and unlocked and are migrated to v2 with the vault key alone.

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::header_v1::{
    self as v1, slot_aad, unwrap, wrap, DURESS_LEN, KDF_ALG_ARGON2ID, MAC_LEN, MAGIC,
    SLOT_PASSWORD, SLOT_RECOVERY, WRAPPED_LEN,
};
use crate::kdf::{derive_master_key, duress_tag, hkdf32, labels, mac_key, password_kek, KdfParams};
use crate::keys::{DuressTag, MasterKey, VaultKey};
use crate::recovery::{recovery_kek, RecoveryKey};
use crate::rng::{self, OsRandom, RandomSource};

const VERSION: u16 = 2;
pub const SLOT_COUNT: usize = 8;
/// Slot of the main vault.
pub const MAIN_SLOT: u8 = 0;
/// Slot of the first Inner Enclave.
pub const INNER_SLOT: u8 = 1;
/// Slots an Inner Enclave can take, lowest first.
pub const INNER_SLOTS: [u8; 2] = [1, 2];
const SLOT_LEN: usize = WRAPPED_LEN * 2 + MAC_LEN;
const PREFIX_LEN: usize = 51;
const HEADER_LEN: usize = PREFIX_LEN + SLOT_COUNT * SLOT_LEN + DURESS_LEN;

/// One slot pair: `password wrap ‖ recovery wrap ‖ slot MAC`. A filler if unused.
type Slot = [u8; SLOT_LEN];

/// `free_seed_i` (crypto §6.7.1): marks slot `i` free; derived from the main vault key.
pub fn free_seed(main_vk: &VaultKey, vault_id: &[u8; 16], i: u8) -> Zeroizing<[u8; 32]> {
    let key = hkdf32(main_vk.as_bytes(), vault_id, labels::FREE_SLOT);
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(&*key).expect("HMAC accepts any key length");
    mac.update(&[i]);
    Zeroizing::new(mac.finalize().into_bytes().into())
}

/// `filler_i = HKDF-Expand(free_seed_i, "free-slot-fill", 152)`.
fn filler(seed: &[u8; 32]) -> Slot {
    let mut out = [0u8; SLOT_LEN];
    Hkdf::<Sha256>::from_prk(seed)
        .expect("32-byte PRK")
        .expand(labels::FREE_SLOT_FILL, &mut out)
        .expect("152 bytes is a valid HKDF-SHA256 output length");
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct V2 {
    vault_id: [u8; 16],
    params: KdfParams,
    salt: [u8; 16],
    slots: [Slot; SLOT_COUNT],
    duress: [u8; DURESS_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Repr {
    V1(Box<v1::VaultHeader>),
    V2(Box<V2>),
}

/// Parsed header, v1 or v2. Holds only public data and wrapped keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultHeader(Repr);

/// Result of a password unlock attempt (crypto §6.7).
#[derive(Debug)]
pub enum UnlockOutcome {
    /// The vault key and the slot it was found in (always 0 for a v1 header).
    Open(VaultKey, u8),
    /// With the master key of the duress password; `None` for a v1 header.
    Duress(Option<MasterKey>),
    WrongPassword,
}

fn password_wrap(s: &Slot) -> &[u8; WRAPPED_LEN] {
    s[..WRAPPED_LEN].try_into().expect("fixed slot layout")
}

fn recovery_wrap(s: &Slot) -> &[u8; WRAPPED_LEN] {
    s[WRAPPED_LEN..WRAPPED_LEN * 2]
        .try_into()
        .expect("fixed slot layout")
}

fn slot_mac(s: &Slot) -> &[u8] {
    &s[WRAPPED_LEN * 2..]
}

fn slot_index(i: u8) -> Result<usize> {
    let i = usize::from(i);
    if i < SLOT_COUNT {
        Ok(i)
    } else {
        Err(Error::InvalidInput)
    }
}

impl V2 {
    /// Bytes 0..51: magic, version, reserved, vault_id, KDF block, slot count.
    fn prefix(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PREFIX_LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&self.vault_id);
        out.extend_from_slice(&self.kdf_block());
        out.push(SLOT_COUNT as u8);
        out
    }

    fn kdf_block(&self) -> [u8; 26] {
        let mut out = [0u8; 26];
        out[0] = KDF_ALG_ARGON2ID;
        out[1..5].copy_from_slice(&self.params.m_kib.to_be_bytes());
        out[5..9].copy_from_slice(&self.params.t.to_be_bytes());
        out[9] = self.params.p;
        out[10..].copy_from_slice(&self.salt);
        out
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.prefix();
        for s in &self.slots {
            out.extend_from_slice(s);
        }
        out.extend_from_slice(&self.duress);
        out
    }

    fn mac(&self, vk: &VaultKey, i: usize) -> Hmac<Sha256> {
        let key = mac_key(vk, &self.vault_id);
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_bytes())
            .expect("HMAC accepts any key length");
        mac.update(&self.prefix());
        mac.update(&[i as u8]);
        mac.update(&self.slots[i][..WRAPPED_LEN * 2]);
        if i == usize::from(MAIN_SLOT) {
            mac.update(&self.duress);
        }
        mac
    }

    fn seal(&mut self, vk: &VaultKey, i: usize) {
        let tag: [u8; MAC_LEN] = self.mac(vk, i).finalize().into_bytes().into();
        self.slots[i][WRAPPED_LEN * 2..].copy_from_slice(&tag);
    }

    /// Constant-time check of slot `i`'s MAC under `vk`.
    fn verify(&self, vk: &VaultKey, i: usize) -> bool {
        self.mac(vk, i)
            .verify_slice(slot_mac(&self.slots[i]))
            .is_ok()
    }

    /// Writes the fillers of `main_vk` into slots `range`.
    fn fill_free(&mut self, main_vk: &VaultKey, range: core::ops::Range<usize>) {
        for i in range {
            self.slots[i] = filler(&free_seed(main_vk, &self.vault_id, i as u8));
        }
    }

    /// Whether slot `i` holds the filler of `main_vk`.
    fn is_free(&self, main_vk: &VaultKey, i: usize) -> bool {
        let f = filler(&free_seed(main_vk, &self.vault_id, i as u8));
        bool::from(self.slots[i].ct_eq(&f))
    }

    /// The slot whose MAC verifies under `vk`; checks all slots.
    fn owner(&self, vk: &VaultKey) -> Option<u8> {
        let mut found = None;
        for i in (0..SLOT_COUNT).rev() {
            if self.verify(vk, i) {
                found = Some(i as u8);
            }
        }
        found
    }

    fn aad(&self, ty: u8) -> Vec<u8> {
        slot_aad(ty, &self.vault_id, &self.kdf_block())
    }

    /// Lowest slot whose `select` wrap opens with `kek`; tries all slots every time.
    fn try_all(
        &self,
        kek: &crate::keys::Kek,
        ty: u8,
        select: fn(&Slot) -> &[u8; WRAPPED_LEN],
    ) -> Option<(VaultKey, usize)> {
        let aad = self.aad(ty);
        let mut found = None;
        for (i, s) in self.slots.iter().enumerate() {
            if let Some(vk) = unwrap(kek, select(s), &aad) {
                if found.is_none() {
                    found = Some((vk, i));
                }
            }
        }
        found
    }

    /// Fails with `PasswordInUse` if `password` opens a slot other than `except`, and with
    /// `DuressEqualsPassword` if it is the duress password. Returns its master key, so the
    /// caller needs no second Argon2id run.
    fn check_free(&self, password: &str, except: Option<usize>) -> Result<MasterKey> {
        let mk = derive_master_key(password, &self.salt, &self.params)?;
        let kek = password_kek(&mk, &self.vault_id);
        let aad = self.aad(SLOT_PASSWORD);
        let mut used = Choice::from(0);
        for (i, s) in self.slots.iter().enumerate() {
            let opens = unwrap(&kek, password_wrap(s), &aad).is_some();
            used |= Choice::from(u8::from(opens && Some(i) != except));
        }
        if bool::from(used) {
            return Err(Error::PasswordInUse);
        }
        if duress_tag(&mk, &self.vault_id).ct_eq(&DuressTag::from_bytes(self.duress)) {
            return Err(Error::DuressEqualsPassword);
        }
        Ok(mk)
    }
}

impl VaultHeader {
    /// Strict parser for v1 and v2 headers.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 8 || &bytes[..4] != MAGIC {
            return Err(Error::HeaderFormat);
        }
        match u16::from_be_bytes([bytes[4], bytes[5]]) {
            1 => Ok(Self(Repr::V1(Box::new(v1::VaultHeader::parse(bytes)?)))),
            VERSION => Self::parse_v2(bytes),
            _ => Err(Error::HeaderFormat),
        }
    }

    fn parse_v2(b: &[u8]) -> Result<Self> {
        if b.len() != HEADER_LEN || b[6..8] != [0, 0] || b[24] != KDF_ALG_ARGON2ID {
            return Err(Error::HeaderFormat);
        }
        let u32_at = |o: usize| u32::from_be_bytes(b[o..o + 4].try_into().expect("in bounds"));
        let params = KdfParams {
            m_kib: u32_at(25),
            t: u32_at(29),
            p: b[33],
        };
        params.validate()?;
        if usize::from(b[50]) != SLOT_COUNT {
            return Err(Error::HeaderFormat);
        }
        let mut slots = [[0u8; SLOT_LEN]; SLOT_COUNT];
        for (i, s) in slots.iter_mut().enumerate() {
            let o = PREFIX_LEN + i * SLOT_LEN;
            s.copy_from_slice(&b[o..o + SLOT_LEN]);
        }
        let h = V2 {
            vault_id: b[8..24].try_into().expect("in bounds"),
            params,
            salt: b[34..50].try_into().expect("in bounds"),
            slots,
            duress: b[HEADER_LEN - DURESS_LEN..].try_into().expect("in bounds"),
        };
        debug_assert_eq!(h.to_bytes(), b);
        Ok(Self(Repr::V2(Box::new(h))))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match &self.0 {
            Repr::V1(h) => h.to_bytes(),
            Repr::V2(h) => h.to_bytes(),
        }
    }

    pub fn vault_id(&self) -> &[u8; 16] {
        match &self.0 {
            Repr::V1(h) => h.vault_id(),
            Repr::V2(h) => &h.vault_id,
        }
    }

    pub fn kdf_params(&self) -> KdfParams {
        match &self.0 {
            Repr::V1(h) => h.kdf_params(),
            Repr::V2(h) => h.params,
        }
    }

    /// True for a v1 header that still needs the migration (vault-format §3.3).
    pub fn is_v1(&self) -> bool {
        matches!(self.0, Repr::V1(_))
    }

    /// The slot that belongs to `vk`, if any; slot 0 for a v1 header with a valid MAC.
    pub fn slot_of(&self, vk: &VaultKey) -> Option<u8> {
        match &self.0 {
            Repr::V1(h) => h.verify_mac(vk).ok().map(|()| MAIN_SLOT),
            Repr::V2(h) => h.owner(vk),
        }
    }

    /// Verifies that `vk` owns slot `slot` (v1: the header MAC, slot 0 only).
    pub(crate) fn verify_slot(&self, vk: &VaultKey, slot: u8) -> Result<()> {
        let ok = match &self.0 {
            Repr::V1(h) => slot == MAIN_SLOT && h.verify_mac(vk).is_ok(),
            Repr::V2(h) => slot_index(slot).is_ok_and(|i| h.verify(vk, i)),
        };
        if ok {
            Ok(())
        } else {
            Err(Error::HeaderTampered)
        }
    }

    /// The main vault's MAC check, used by the biometric and PIN slots (crypto §12).
    pub(crate) fn verify_mac(&self, vk: &VaultKey) -> Result<()> {
        self.verify_slot(vk, MAIN_SLOT)
    }

    /// Enclave Link (crypto §6.8.1): whether slot `i`'s MAC verifies under `vk`.
    pub(crate) fn slot_verifies(&self, vk: &VaultKey, i: u8) -> bool {
        matches!(&self.0, Repr::V2(h) if slot_index(i).is_ok_and(|i| h.verify(vk, i)))
    }

    /// Enclave Link (crypto §6.8.1): recomputes slot `i`'s MAC under `vk`, wraps unchanged.
    pub(crate) fn resealed(&self, vk: &VaultKey, i: u8) -> Result<VaultHeader> {
        let mut h = self.v2()?.clone();
        h.seal(vk, slot_index(i)?);
        Ok(Self(Repr::V2(Box::new(h))))
    }

    /// Whether slot `i` holds the free-slot filler of the main vault key `main_vk`.
    pub(crate) fn slot_is_free(&self, main_vk: &VaultKey, i: u8) -> bool {
        matches!(&self.0, Repr::V2(h) if i != MAIN_SLOT && slot_index(i).is_ok_and(|i| h.is_free(main_vk, i)))
    }

    fn v2(&self) -> Result<&V2> {
        match &self.0 {
            Repr::V2(h) => Ok(h.as_ref()),
            Repr::V1(_) => Err(Error::HeaderFormat),
        }
    }

    /// A copy for editing slot `slot`; `vk` must own it.
    fn edit(&self, vk: &VaultKey, slot: u8) -> Result<(V2, usize)> {
        self.verify_slot(vk, slot)?;
        Ok((self.v2()?.clone(), slot_index(slot)?))
    }
}

/// Creates a new v2 header with the main vault in slot 0.
pub fn create(password: &str, params: KdfParams) -> Result<(VaultHeader, VaultKey, RecoveryKey)> {
    create_with(password, params, &mut OsRandom)
}

/// Random draw order: vault_id, salt, vk, recovery key, password nonce, recovery nonce,
/// duress (32). Slots 1..7 are fillers.
pub fn create_with(
    password: &str,
    params: KdfParams,
    rng: &mut impl RandomSource,
) -> Result<(VaultHeader, VaultKey, RecoveryKey)> {
    params.validate()?;
    let vault_id = rng::array::<16>(rng)?;
    let salt = rng::array::<16>(rng)?;
    let vk = VaultKey::from_bytes(rng::array::<32>(rng)?);
    let rk = RecoveryKey::generate_with(rng)?;
    let mut h = V2 {
        vault_id,
        params,
        salt,
        slots: [[0u8; SLOT_LEN]; SLOT_COUNT],
        duress: [0u8; DURESS_LEN],
    };
    let mk = derive_master_key(password, &salt, &params)?;
    let pw = wrap(
        &password_kek(&mk, &vault_id),
        &vk,
        &h.aad(SLOT_PASSWORD),
        rng,
    )?;
    let rec = wrap(
        &recovery_kek(&rk, &vault_id),
        &vk,
        &h.aad(SLOT_RECOVERY),
        rng,
    )?;
    h.slots[0][..WRAPPED_LEN].copy_from_slice(&pw);
    h.slots[0][WRAPPED_LEN..WRAPPED_LEN * 2].copy_from_slice(&rec);
    rng.fill(&mut h.duress)?;
    h.fill_free(&vk, 1..SLOT_COUNT);
    h.seal(&vk, 0);
    Ok((VaultHeader(Repr::V2(Box::new(h))), vk, rk))
}

/// One Argon2id run per attempt; all slots are tried every time (crypto §6.7).
pub fn unlock(header: &VaultHeader, password: &str) -> Result<UnlockOutcome> {
    let h = match &header.0 {
        Repr::V1(h) => {
            return Ok(match v1::unlock(h, password)? {
                v1::UnlockOutcome::Open(vk) => UnlockOutcome::Open(vk, MAIN_SLOT),
                v1::UnlockOutcome::Duress => UnlockOutcome::Duress(None),
                v1::UnlockOutcome::WrongPassword => UnlockOutcome::WrongPassword,
            })
        }
        Repr::V2(h) => h,
    };
    let mk = derive_master_key(password, &h.salt, &h.params)?;
    let kek = password_kek(&mk, &h.vault_id);
    if let Some((vk, i)) = h.try_all(&kek, SLOT_PASSWORD, password_wrap) {
        if !h.verify(&vk, i) {
            return Err(Error::HeaderTampered);
        }
        return Ok(UnlockOutcome::Open(vk, i as u8));
    }
    if duress_tag(&mk, &h.vault_id).ct_eq(&DuressTag::from_bytes(h.duress)) {
        return Ok(UnlockOutcome::Duress(Some(mk)));
    }
    Ok(UnlockOutcome::WrongPassword)
}

/// Recovery unlock over all slots; returns the vault key and its slot.
pub fn unlock_recovery(header: &VaultHeader, rk: &RecoveryKey) -> Result<(VaultKey, u8)> {
    let h = match &header.0 {
        Repr::V1(h) => return v1::unlock_recovery(h, rk).map(|vk| (vk, MAIN_SLOT)),
        Repr::V2(h) => h,
    };
    let kek = recovery_kek(rk, &h.vault_id);
    let (vk, i) = h
        .try_all(&kek, SLOT_RECOVERY, recovery_wrap)
        .ok_or(Error::WrongRecoveryKey)?;
    if !h.verify(&vk, i) {
        return Err(Error::WrongRecoveryKey);
    }
    Ok((vk, i as u8))
}

/// v1 → v2 (vault-format §3.3): the v1 wraps and duress tag move unchanged into slot 0;
/// slots 1..7 get fillers. Deterministic.
pub fn migrate(header: &VaultHeader, vk: &VaultKey) -> Result<VaultHeader> {
    let Repr::V1(old) = &header.0 else {
        return Err(Error::HeaderFormat);
    };
    old.verify_mac(vk)?;
    let mut h = V2 {
        vault_id: *old.vault_id(),
        params: old.kdf_params(),
        salt: *old.salt(),
        slots: [[0u8; SLOT_LEN]; SLOT_COUNT],
        duress: *old.slot_duress(),
    };
    h.slots[0][..WRAPPED_LEN].copy_from_slice(old.slot_password());
    h.slots[0][WRAPPED_LEN..WRAPPED_LEN * 2].copy_from_slice(old.slot_recovery());
    h.fill_free(vk, 1..SLOT_COUNT);
    h.seal(vk, 0);
    Ok(VaultHeader(Repr::V2(Box::new(h))))
}

/// Re-wraps slot `slot` under `new_password`. Salt, KDF parameters, the other slots and the
/// duress tag stay unchanged, so a duress password stays valid.
pub fn change_password(
    header: &VaultHeader,
    vk: &VaultKey,
    slot: u8,
    new_password: &str,
) -> Result<VaultHeader> {
    change_password_with(header, vk, slot, new_password, &mut OsRandom)
}

/// Random draw order: password nonce.
pub fn change_password_with(
    header: &VaultHeader,
    vk: &VaultKey,
    slot: u8,
    new_password: &str,
    rng: &mut impl RandomSource,
) -> Result<VaultHeader> {
    let (mut h, i) = header.edit(vk, slot)?;
    let mk = h.check_free(new_password, Some(i))?;
    let pw = wrap(
        &password_kek(&mk, &h.vault_id),
        vk,
        &h.aad(SLOT_PASSWORD),
        rng,
    )?;
    h.slots[i][..WRAPPED_LEN].copy_from_slice(&pw);
    h.seal(vk, i);
    Ok(VaultHeader(Repr::V2(Box::new(h))))
}

/// Stores the duress tag (main vault only). Rejects a password that opens any slot.
pub fn set_duress(
    header: &VaultHeader,
    vk: &VaultKey,
    duress_password: &str,
) -> Result<VaultHeader> {
    set_duress_keyed(header, vk, duress_password).map(|(h, _)| h)
}

/// `set_duress`, with the master key of the duress password.
pub(crate) fn set_duress_keyed(
    header: &VaultHeader,
    vk: &VaultKey,
    duress_password: &str,
) -> Result<(VaultHeader, MasterKey)> {
    let (mut h, i) = header.edit(vk, MAIN_SLOT)?;
    let mk = derive_master_key(duress_password, &h.salt, &h.params)?;
    let kek = password_kek(&mk, &h.vault_id);
    if h.try_all(&kek, SLOT_PASSWORD, password_wrap).is_some() {
        return Err(Error::DuressEqualsPassword);
    }
    h.duress = *duress_tag(&mk, &h.vault_id).as_bytes();
    h.seal(vk, i);
    Ok((VaultHeader(Repr::V2(Box::new(h))), mk))
}

/// Replaces the duress tag with random bytes (main vault only).
pub(crate) fn disable_duress(header: &VaultHeader, vk: &VaultKey) -> Result<VaultHeader> {
    let (mut h, i) = header.edit(vk, MAIN_SLOT)?;
    rng::fill(&mut h.duress)?;
    h.seal(vk, i);
    Ok(VaultHeader(Repr::V2(Box::new(h))))
}

pub fn rotate_recovery(
    header: &VaultHeader,
    vk: &VaultKey,
    slot: u8,
) -> Result<(VaultHeader, RecoveryKey)> {
    rotate_recovery_with(header, vk, slot, &mut OsRandom)
}

/// Random draw order: recovery key, recovery nonce.
pub fn rotate_recovery_with(
    header: &VaultHeader,
    vk: &VaultKey,
    slot: u8,
    rng: &mut impl RandomSource,
) -> Result<(VaultHeader, RecoveryKey)> {
    let (mut h, i) = header.edit(vk, slot)?;
    let rk = RecoveryKey::generate_with(rng)?;
    let rec = wrap(
        &recovery_kek(&rk, &h.vault_id),
        vk,
        &h.aad(SLOT_RECOVERY),
        rng,
    )?;
    h.slots[i][WRAPPED_LEN..WRAPPED_LEN * 2].copy_from_slice(&rec);
    h.seal(vk, i);
    Ok((VaultHeader(Repr::V2(Box::new(h))), rk))
}

/// Writes a new vault into slot `slot` (≥ 1) from the main vault; whatever was there is gone,
/// so callers pick a free slot first (`free_inner_slot`). Returns the header, the new vault
/// key and its recovery key.
pub fn add_vault(
    header: &VaultHeader,
    main_vk: &VaultKey,
    slot: u8,
    password: &str,
) -> Result<(VaultHeader, VaultKey, RecoveryKey)> {
    add_vault_with(header, main_vk, slot, password, &mut OsRandom)
}

/// Random draw order: vk, recovery key, password nonce, recovery nonce.
pub fn add_vault_with(
    header: &VaultHeader,
    main_vk: &VaultKey,
    slot: u8,
    password: &str,
    rng: &mut impl RandomSource,
) -> Result<(VaultHeader, VaultKey, RecoveryKey)> {
    header.verify_slot(main_vk, MAIN_SLOT)?;
    let i = slot_index(slot)?;
    if i == usize::from(MAIN_SLOT) {
        return Err(Error::InvalidInput);
    }
    let mut h = header.v2()?.clone();
    let mk = h.check_free(password, Some(i))?;
    let vk = VaultKey::from_bytes(rng::array::<32>(rng)?);
    let rk = RecoveryKey::generate_with(rng)?;
    let pw = wrap(
        &password_kek(&mk, &h.vault_id),
        &vk,
        &h.aad(SLOT_PASSWORD),
        rng,
    )?;
    let rec = wrap(
        &recovery_kek(&rk, &h.vault_id),
        &vk,
        &h.aad(SLOT_RECOVERY),
        rng,
    )?;
    h.slots[i][..WRAPPED_LEN].copy_from_slice(&pw);
    h.slots[i][WRAPPED_LEN..WRAPPED_LEN * 2].copy_from_slice(&rec);
    h.seal(&vk, i);
    Ok((VaultHeader(Repr::V2(Box::new(h))), vk, rk))
}

/// Overwrites slot `slot` (≥ 1), which `vk` must own (crypto-shredding): with its filler if
/// the sub vault kept `free_seed`, so the main vault sees the slot free again, else random.
pub fn clear_vault(
    header: &VaultHeader,
    vk: &VaultKey,
    slot: u8,
    free_seed: Option<&[u8; 32]>,
) -> Result<VaultHeader> {
    if slot == MAIN_SLOT {
        return Err(Error::InvalidInput);
    }
    let (mut h, i) = header.edit(vk, slot)?;
    match free_seed {
        Some(seed) => h.slots[i] = filler(seed),
        None => rng::fill(&mut h.slots[i])?,
    }
    Ok(VaultHeader(Repr::V2(Box::new(h))))
}

/// Lowest free Inner Enclave slot as seen by the main vault (crypto §6.7.1); None if both
/// are taken. Never overwrite a slot this does not return.
pub fn free_inner_slot(header: &VaultHeader, main_vk: &VaultKey) -> Result<Option<u8>> {
    header.verify_slot(main_vk, MAIN_SLOT)?;
    let h = header.v2()?;
    Ok(INNER_SLOTS
        .into_iter()
        .find(|&i| h.is_free(main_vk, usize::from(i))))
}

/// Resets slots 1..7 to their fillers (main vault only): deletes every sub vault.
pub fn clear_sub_vaults(header: &VaultHeader, main_vk: &VaultKey) -> Result<VaultHeader> {
    let (mut h, _) = header.edit(main_vk, MAIN_SLOT)?;
    h.fill_free(main_vk, 1..SLOT_COUNT);
    Ok(VaultHeader(Repr::V2(Box::new(h))))
}

/// Header for an export of the vault in `slot`: its wraps on slot 0 with a new MAC, slots 1..7
/// the fillers of `vk` (it becomes the main vault of the export) and a random duress tag
/// (crypto §6.7).
pub fn export_header(header: &VaultHeader, vk: &VaultKey, slot: u8) -> Result<VaultHeader> {
    export_header_with(header, vk, slot, &mut OsRandom)
}

/// Random draw order: duress (32).
pub fn export_header_with(
    header: &VaultHeader,
    vk: &VaultKey,
    slot: u8,
    rng: &mut impl RandomSource,
) -> Result<VaultHeader> {
    let (src, i) = header.edit(vk, slot)?;
    let mut h = src.clone();
    h.slots[0] = src.slots[i];
    rng.fill(&mut h.duress)?;
    h.fill_free(vk, 1..SLOT_COUNT);
    h.seal(vk, 0);
    Ok(VaultHeader(Repr::V2(Box::new(h))))
}

/// v1 bytes with the main vault's wraps and duress tag, for migration tests.
#[cfg(test)]
pub(crate) fn v1_bytes_for_tests(header: &VaultHeader, vk: &VaultKey) -> Vec<u8> {
    let h = header.v2().expect("v2 header");
    let s = &h.slots[0];
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&[0, 1, 0, 0]);
    out.extend_from_slice(&h.vault_id);
    out.extend_from_slice(&h.kdf_block());
    out.push(3);
    for (ty, body) in [
        (SLOT_PASSWORD, &password_wrap(s)[..]),
        (SLOT_RECOVERY, &recovery_wrap(s)[..]),
        (0x03, &h.duress[..]),
    ] {
        out.push(ty);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
    }
    let key = mac_key(vk, &h.vault_id);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_bytes()).expect("any length");
    mac.update(&out);
    out.extend_from_slice(&mac.finalize().into_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;

    const PW: &str = "correct horse battery staple";
    const INNER: &str = "a different inner password";
    const DURESS: &str = "another password entirely";

    struct Fixture {
        header: VaultHeader,
        vk: [u8; 32],
        rk: String,
        /// Header with an Inner Enclave in slot 1.
        two: VaultHeader,
        inner_vk: [u8; 32],
        inner_rk: String,
    }

    fn fixture() -> &'static Fixture {
        static F: OnceLock<Fixture> = OnceLock::new();
        F.get_or_init(|| {
            let (header, vk, rk) = create(PW, KdfParams::DEFAULT).unwrap();
            let (two, ivk, irk) = add_vault(&header, &vk, INNER_SLOT, INNER).unwrap();
            Fixture {
                header,
                vk: *vk.expose_for_test_vectors(),
                rk: rk.encode().to_string(),
                two,
                inner_vk: *ivk.expose_for_test_vectors(),
                inner_rk: irk.encode().to_string(),
            }
        })
    }

    fn vk() -> VaultKey {
        VaultKey::from_bytes(fixture().vk)
    }

    fn ivk() -> VaultKey {
        VaultKey::from_bytes(fixture().inner_vk)
    }

    fn open(h: &VaultHeader, pw: &str) -> ([u8; 32], u8) {
        match unlock(h, pw).unwrap() {
            UnlockOutcome::Open(k, i) => (*k.expose_for_test_vectors(), i),
            other => panic!("expected Open, got {other:?}"),
        }
    }

    fn format_err(b: &[u8]) {
        assert_eq!(VaultHeader::parse(b).unwrap_err(), Error::HeaderFormat);
    }

    #[test]
    fn layout_and_roundtrip() {
        let b = fixture().header.to_bytes();
        assert_eq!(b.len(), 1299);
        assert_eq!(&b[..8], b"ZENV\x00\x02\x00\x00");
        assert_eq!(b[24], 1);
        assert_eq!(b[50], 8);
        let parsed = VaultHeader::parse(&b).unwrap();
        assert_eq!(parsed, fixture().header);
        assert_eq!(parsed.to_bytes(), b);
        assert!(!parsed.is_v1());
    }

    #[test]
    fn rejects_malformed() {
        let b = fixture().header.to_bytes();
        for (at, v) in [(0, b'X'), (5, 3), (6, 1), (24, 2), (50, 7)] {
            let mut x = b.clone();
            x[at] = v;
            format_err(&x);
        }
        format_err(&b[..b.len() - 1]);
        let mut long = b.clone();
        long.push(0);
        format_err(&long);
        let mut low_m = b.clone();
        low_m[25..29].copy_from_slice(&1024u32.to_be_bytes());
        assert_eq!(
            VaultHeader::parse(&low_m).unwrap_err(),
            Error::InvalidKdfParams
        );
    }

    #[test]
    fn main_and_inner_open_their_own_slot() {
        let f = fixture();
        assert_eq!(open(&f.two, PW), (f.vk, 0));
        assert_eq!(open(&f.two, INNER), (f.inner_vk, 1));
        assert!(matches!(
            unlock(&f.two, "wrong").unwrap(),
            UnlockOutcome::WrongPassword
        ));
        // Adding the inner vault leaves slot 0 and the duress tag untouched.
        assert_eq!(
            f.two.to_bytes()[..51 + 152],
            f.header.to_bytes()[..51 + 152]
        );
        assert_eq!(f.two.slot_of(&vk()), Some(0));
        assert_eq!(f.two.slot_of(&ivk()), Some(1));
    }

    #[test]
    fn recovery_opens_own_slot() {
        let f = fixture();
        let (k, i) = unlock_recovery(&f.two, &RecoveryKey::decode(&f.inner_rk).unwrap()).unwrap();
        assert_eq!((*k.expose_for_test_vectors(), i), (f.inner_vk, 1));
        let (k, i) = unlock_recovery(&f.two, &RecoveryKey::decode(&f.rk).unwrap()).unwrap();
        assert_eq!((*k.expose_for_test_vectors(), i), (f.vk, 0));
    }

    #[test]
    fn used_and_duress_passwords_are_rejected() {
        let f = fixture();
        let with_duress = set_duress(&f.two, &vk(), DURESS).unwrap();
        assert_eq!(
            set_duress(&f.two, &vk(), INNER).unwrap_err(),
            Error::DuressEqualsPassword
        );
        assert_eq!(
            change_password(&with_duress, &vk(), 0, INNER).unwrap_err(),
            Error::PasswordInUse
        );
        assert_eq!(
            change_password(&with_duress, &ivk(), 1, PW).unwrap_err(),
            Error::PasswordInUse
        );
        assert_eq!(
            change_password(&with_duress, &ivk(), 1, DURESS).unwrap_err(),
            Error::DuressEqualsPassword
        );
        assert!(matches!(
            add_vault(&with_duress, &vk(), 1, PW),
            Err(Error::PasswordInUse)
        ));
        // Re-using the own current password is fine.
        change_password(&with_duress, &ivk(), 1, INNER).unwrap();
    }

    #[test]
    fn duress_survives_password_changes_and_inner_changes() {
        let f = fixture();
        let h = set_duress(&f.two, &vk(), DURESS).unwrap();
        let h = change_password(&h, &vk(), 0, "new main password").unwrap();
        let h = change_password(&h, &ivk(), 1, "new inner password").unwrap();
        assert!(matches!(
            unlock(&h, DURESS).unwrap(),
            UnlockOutcome::Duress(_)
        ));
        assert_eq!(open(&h, "new main password").1, 0);
        assert_eq!(open(&h, "new inner password").1, 1);
        // Changing duress does not break the inner slot's MAC.
        let h = disable_duress(&h, &vk()).unwrap();
        h.verify_slot(&ivk(), 1).unwrap();
        h.verify_slot(&vk(), 0).unwrap();
    }

    #[test]
    fn main_only_operations() {
        let f = fixture();
        assert_eq!(
            set_duress(&f.two, &ivk(), DURESS).unwrap_err(),
            Error::HeaderTampered
        );
        assert_eq!(
            disable_duress(&f.two, &ivk()).unwrap_err(),
            Error::HeaderTampered
        );
        assert_eq!(f.two.verify_mac(&ivk()).unwrap_err(), Error::HeaderTampered);
        assert!(add_vault(&f.two, &ivk(), 2, "yet another one").is_err());
        assert!(matches!(
            add_vault(&f.two, &vk(), 0, "x y z"),
            Err(Error::InvalidInput)
        ));
        assert_eq!(
            clear_vault(&f.two, &vk(), 0, None).unwrap_err(),
            Error::InvalidInput
        );
    }

    #[test]
    fn clearing_inner_slot_shreds_it() {
        let f = fixture();
        let h = clear_vault(&f.two, &ivk(), 1, None).unwrap();
        assert!(matches!(
            unlock(&h, INNER).unwrap(),
            UnlockOutcome::WrongPassword
        ));
        assert_eq!(open(&h, PW).1, 0);
        assert_eq!(h.to_bytes().len(), 1299);
        assert_eq!(
            clear_vault(&f.two, &vk(), 1, None).unwrap_err(),
            Error::HeaderTampered
        );
    }

    #[test]
    fn free_slots_are_found_and_never_reused() {
        let f = fixture();
        assert_eq!(free_inner_slot(&f.header, &vk()).unwrap(), Some(1));
        assert_eq!(free_inner_slot(&f.two, &vk()).unwrap(), Some(2));
        let (three, _, _) = add_vault(&f.two, &vk(), 2, "second inner password").unwrap();
        assert_eq!(free_inner_slot(&three, &vk()).unwrap(), None);
        assert_eq!(open(&three, INNER).1, 1);
        assert_eq!(open(&three, "second inner password").1, 2);
        // Only the main vault can tell.
        assert_eq!(
            free_inner_slot(&f.two, &ivk()).unwrap_err(),
            Error::HeaderTampered
        );
    }

    #[test]
    fn clearing_with_seed_frees_the_slot() {
        let f = fixture();
        let seed = free_seed(&vk(), f.two.vault_id(), 1);
        let h = clear_vault(&f.two, &ivk(), 1, Some(&seed)).unwrap();
        assert_eq!(free_inner_slot(&h, &vk()).unwrap(), Some(1));
        assert_eq!(h.to_bytes(), f.header.to_bytes());
        // Without the seed the slot stays taken for the main vault.
        let h = clear_vault(&f.two, &ivk(), 1, None).unwrap();
        assert_eq!(free_inner_slot(&h, &vk()).unwrap(), Some(2));
    }

    #[test]
    fn clearing_sub_vaults_frees_all() {
        let f = fixture();
        let (three, _, _) = add_vault(&f.two, &vk(), 2, "second inner password").unwrap();
        let h = clear_sub_vaults(&three, &vk()).unwrap();
        assert_eq!(h.to_bytes(), f.header.to_bytes());
        assert!(matches!(
            unlock(&h, INNER).unwrap(),
            UnlockOutcome::WrongPassword
        ));
        assert_eq!(open(&h, PW), (f.vk, 0));
        assert!(clear_sub_vaults(&three, &ivk()).is_err());
    }

    #[test]
    fn fillers_differ_per_slot_and_vault() {
        let f = fixture();
        let a = free_seed(&vk(), f.header.vault_id(), 1);
        let b = free_seed(&vk(), f.header.vault_id(), 2);
        let c = free_seed(&ivk(), f.header.vault_id(), 1);
        assert_ne!(filler(&a), filler(&b));
        assert_ne!(filler(&a), filler(&c));
    }

    #[test]
    fn replacing_inner_kills_old_one() {
        let f = fixture();
        let (h, _, _) = add_vault(&f.two, &vk(), 1, "replacement inner").unwrap();
        assert_eq!(open(&h, "replacement inner").1, 1);
        assert!(matches!(
            unlock(&h, INNER).unwrap(),
            UnlockOutcome::WrongPassword
        ));
        assert_eq!(h.slot_of(&ivk()), None);
    }

    #[test]
    fn moved_slot_fails_mac() {
        let f = fixture();
        let mut b = f.two.to_bytes();
        // Move the inner slot to slot 3: unwraps, but the index is bound by the MAC.
        let inner = b[51 + 152..51 + 304].to_vec();
        b[51 + 3 * 152..51 + 4 * 152].copy_from_slice(&inner);
        b[51 + 152..51 + 304].fill(0x55);
        let h = VaultHeader::parse(&b).unwrap();
        assert_eq!(unlock(&h, INNER).unwrap_err(), Error::HeaderTampered);
    }

    #[test]
    fn tampering_is_detected() {
        let f = fixture();
        let b = f.two.to_bytes();
        // Any change in the prefix, own slot or (for slot 0) duress breaks that slot.
        for at in [8, 36, 45, 51 + 70, 51 + 130, 1267, 1298] {
            let mut x = b.clone();
            x[at] ^= 1;
            let h = VaultHeader::parse(&x).unwrap();
            assert!(h.verify_slot(&vk(), 0).is_err(), "byte {at}");
        }
        // The inner slot does not cover duress.
        let mut x = b.clone();
        x[1280] ^= 1;
        VaultHeader::parse(&x)
            .unwrap()
            .verify_slot(&ivk(), 1)
            .unwrap();
    }

    #[test]
    fn export_header_puts_vault_on_slot_zero() {
        let f = fixture();
        let h = set_duress(&f.two, &vk(), DURESS).unwrap();
        let e = export_header(&h, &ivk(), 1).unwrap();
        assert_eq!(open(&e, INNER), (f.inner_vk, 0));
        assert!(matches!(
            unlock(&e, PW).unwrap(),
            UnlockOutcome::WrongPassword
        ));
        assert!(matches!(
            unlock(&e, DURESS).unwrap(),
            UnlockOutcome::WrongPassword
        ));
        let (_, i) = unlock_recovery(&e, &RecoveryKey::decode(&f.inner_rk).unwrap()).unwrap();
        assert_eq!(i, 0);
        assert_eq!(free_inner_slot(&e, &ivk()).unwrap(), Some(1));
        let m = export_header(&h, &vk(), 0).unwrap();
        assert_eq!(open(&m, PW), (f.vk, 0));
        assert!(matches!(
            unlock(&m, INNER).unwrap(),
            UnlockOutcome::WrongPassword
        ));
    }

    #[test]
    fn rotate_recovery_per_slot() {
        let f = fixture();
        let (h, rk) = rotate_recovery(&f.two, &ivk(), 1).unwrap();
        assert_eq!(unlock_recovery(&h, &rk).unwrap().1, 1);
        assert!(unlock_recovery(&h, &RecoveryKey::decode(&f.inner_rk).unwrap()).is_err());
        assert_eq!(
            unlock_recovery(&h, &RecoveryKey::decode(&f.rk).unwrap())
                .unwrap()
                .1,
            0
        );
    }

    #[test]
    fn v1_unlocks_and_migrates() {
        let (old, vk1, rk1) = v1::create(PW, KdfParams::DEFAULT).unwrap();
        let old = v1::set_duress(&old, &vk1, DURESS).unwrap();
        let parsed = VaultHeader::parse(&old.to_bytes()).unwrap();
        assert!(parsed.is_v1());
        let (k, i) = open(&parsed, PW);
        assert_eq!((k, i), (*vk1.expose_for_test_vectors(), 0));
        let new = migrate(&parsed, &vk1).unwrap();
        assert_eq!(free_inner_slot(&new, &vk1).unwrap(), Some(1));
        assert!(!new.is_v1());
        assert_eq!(open(&new, PW).1, 0);
        assert_eq!(unlock_recovery(&new, &rk1).unwrap().1, 0);
        assert!(matches!(
            unlock(&new, DURESS).unwrap(),
            UnlockOutcome::Duress(_)
        ));
        assert_eq!(new.vault_id(), parsed.vault_id());
        // Wraps are copied byte for byte.
        let (a, b) = (old.to_bytes(), new.to_bytes());
        assert_eq!(a[54..114], b[51..111]);
        assert_eq!(a[117..177], b[111..171]);
        assert_eq!(migrate(&new, &vk1).unwrap_err(), Error::HeaderFormat);
        assert_eq!(migrate(&parsed, &ivk()).unwrap_err(), Error::HeaderTampered);
    }

    #[test]
    fn v1_edits_are_refused_until_migrated() {
        let (old, vk1, _) = v1::create(PW, KdfParams::DEFAULT).unwrap();
        let parsed = VaultHeader::parse(&old.to_bytes()).unwrap();
        assert_eq!(
            change_password(&parsed, &vk1, 0, "something else").unwrap_err(),
            Error::HeaderFormat
        );
    }

    #[test]
    fn empty_password_is_error() {
        assert_eq!(
            unlock(&fixture().two, "").unwrap_err(),
            Error::EmptyPassword
        );
    }
}

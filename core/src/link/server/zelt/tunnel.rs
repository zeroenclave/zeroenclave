//! The tunnel of ZELT v1, device side: handshake and session over `POST /v1/tunnel`
//! (crypto §6.9.6, link-server-api.md §5).
//! Both ends have a key from the pairing; whoever does not have it gets nowhere. Every session
//! mixes in the secret of an ML-KEM-1024 key pair that only lives until the answer is there, so a
//! stolen key does not open what was recorded before. No elliptic curve is involved.

use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_1024};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::keys::{derive, sha256};
use crate::link::server::{ServerError, ServerResult};
use crate::rng::{self, OsRandom};

const PROLOGUE: &[u8] = b"ZELT v1";
const WHO: &[u8] = b"zeroenclave v1 zelt-who";
const HELLO: &[u8] = b"zeroenclave v1 zelt-hello";
const KEYS: &[u8] = b"zeroenclave v1 zelt-keys";
/// Largest message and its plaintext.
const MAX_MSG: usize = 65_535;
const MAX_PLAIN: usize = MAX_MSG - 16;
const MAX_RECORDS: usize = 256;

/// Ciphertext of ML-KEM-1024 (FIPS 203).
pub(crate) const CT_LEN: usize = 1568;

const FRAME_HS_REQ: u8 = 0x01;
const FRAME_HS_RESP: u8 = 0x02;
const FRAME_REQ: u8 = 0x03;
const FRAME_RESP: u8 = 0x04;

type Key = [u8; 32];

fn seal(key: &Key, n: u64, ad: &[u8], plain: &[u8]) -> ServerResult<Vec<u8>> {
    let payload = Payload {
        msg: plain,
        aad: ad,
    };
    ChaCha20Poly1305::new(key.into())
        .encrypt((&nonce(n)).into(), payload)
        .map_err(|_| ServerError::Protocol)
}

fn open(key: &Key, n: u64, ad: &[u8], sealed: &[u8]) -> ServerResult<Zeroizing<Vec<u8>>> {
    let payload = Payload {
        msg: sealed,
        aad: ad,
    };
    ChaCha20Poly1305::new(key.into())
        .decrypt((&nonce(n)).into(), payload)
        .map(Zeroizing::new)
        .map_err(|_| ServerError::Protocol)
}

fn nonce(n: u64) -> [u8; 12] {
    let mut out = [0; 12];
    out[4..].copy_from_slice(&n.to_le_bytes());
    out
}

fn who(psk: &Key, nd: &Key) -> Key {
    let key = derive(psk, WHO);
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&*key).expect("any key length");
    m.update(nd);
    m.finalize().into_bytes().into()
}

fn hello_key(psk: &Key, nd: &Key) -> Zeroizing<Key> {
    let mut out = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(nd), psk)
        .expand(HELLO, &mut *out)
        .expect("32 bytes is a valid length");
    out
}

/// Keys of one session: `welcome`, device to server, server to device.
struct SessionKeys {
    transcript: Key,
    welcome: Zeroizing<Key>,
    up: Zeroizing<Key>,
    down: Zeroizing<Key>,
}

impl SessionKeys {
    /// `msg2` without the sealed `welcome`: `ns || ct`.
    fn new(psk: &Key, ss: &Key, msg1: &[u8], head2: &[u8]) -> Self {
        let transcript = sha256(&[PROLOGUE, msg1, head2]);
        let mut ikm = Zeroizing::new([0; 64]);
        ikm[..32].copy_from_slice(psk);
        ikm[32..].copy_from_slice(ss);
        let mut okm = Zeroizing::new([0; 96]);
        Hkdf::<Sha256>::new(Some(&transcript), &*ikm)
            .expand(KEYS, &mut *okm)
            .expect("96 bytes is a valid length");
        let part = |i: usize| {
            let mut key = Zeroizing::new([0; 32]);
            key.copy_from_slice(&okm[32 * i..32 * (i + 1)]);
            key
        };
        Self {
            transcript,
            welcome: part(0),
            up: part(1),
            down: part(2),
        }
    }
}

/// A handshake waiting for the server's answer.
pub struct Handshake {
    psk: Zeroizing<Key>,
    /// Of this session only; gone with the handshake.
    kem: DecapsulationKey,
    msg1: Vec<u8>,
}

impl Handshake {
    /// Returns the request frame to send. `psk` is the key shared with the server, or the pairing
    /// key.
    pub fn start(psk: &Key, hello: &[u8]) -> ServerResult<(Self, Vec<u8>)> {
        let nd = rng::array(&mut OsRandom).map_err(|_| ServerError::Rng)?;
        let kem = DecapsulationKey::generate(&ML_KEM_1024).map_err(|_| ServerError::Rng)?;
        let ek = kem.encapsulation_key().and_then(|k| k.key_bytes());
        let ek = ek.map_err(|_| ServerError::Rng)?;
        Self::start_with(psk, hello, &nd, kem, ek.as_ref())
    }

    pub(crate) fn start_with(
        psk: &Key,
        hello: &[u8],
        nd: &Key,
        kem: DecapsulationKey,
        ek: &[u8],
    ) -> ServerResult<(Self, Vec<u8>)> {
        let head = [&nd[..], &who(psk, nd), ek].concat();
        let sealed = seal(&hello_key(psk, nd), 0, &[PROLOGUE, &head].concat(), hello)?;
        let msg1 = [head, sealed].concat();
        let frame = [&[FRAME_HS_REQ], &msg1[..]].concat();
        let hs = Self {
            psk: Zeroizing::new(*psk),
            kem,
            msg1,
        };
        Ok((hs, frame))
    }

    /// Only who has the key can produce a frame that gets through here. Returns the channel and
    /// the plaintext of `welcome`.
    pub fn finish(self, frame: &[u8]) -> ServerResult<(Channel, Vec<u8>)> {
        let bad = || ServerError::Protocol;
        let msg2 = frame.strip_prefix(&[FRAME_HS_RESP]).ok_or_else(bad)?;
        let (head, sealed) = msg2.split_at_checked(32 + CT_LEN).ok_or_else(bad)?;
        // a changed ciphertext gives another secret, and `welcome` does not open
        let shared = self.kem.decapsulate(head[32..].into()).map_err(|_| bad())?;
        let ss: &Key = shared.as_ref().try_into().map_err(|_| bad())?;
        let keys = SessionKeys::new(&self.psk, ss, &self.msg1, head);
        let welcome = open(&keys.welcome, 0, &keys.transcript, sealed)?;
        let channel = Channel {
            hash: sha256(&[&keys.transcript, sealed]),
            send: keys.up,
            recv: keys.down,
            next_send: 0,
            last_recv: None,
        };
        Ok((channel, welcome.to_vec()))
    }
}

/// Both directions with explicit nonces, so a lost answer does not break the session.
pub struct Channel {
    hash: Key,
    send: Zeroizing<Key>,
    recv: Zeroizing<Key>,
    next_send: u64,
    last_recv: Option<u64>,
}

impl Channel {
    /// Names this session in the proof of the link key.
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }

    #[cfg(test)]
    pub(crate) fn set_next_send(&mut self, n: u64) {
        self.next_send = n;
    }

    /// Request frame for one CBOR item.
    pub fn seal(&mut self, sid: &[u8; 8], plain: &[u8]) -> ServerResult<Vec<u8>> {
        let first = self.next_send;
        let mut out = Vec::with_capacity(plain.len() + plain.len() / MAX_PLAIN * 18 + 64);
        out.push(FRAME_REQ);
        out.extend_from_slice(sid);
        out.extend_from_slice(&first.to_be_bytes());
        for chunk in plain.chunks(MAX_PLAIN) {
            let sealed = seal(&self.send, self.next_send, &[], chunk)?;
            out.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
            out.extend_from_slice(&sealed);
            self.next_send += 1;
        }
        Ok(out)
    }

    /// Plaintext of a response frame; refuses replayed and reordered answers.
    pub fn open(&mut self, frame: &[u8]) -> ServerResult<Zeroizing<Vec<u8>>> {
        let bad = || ServerError::Protocol;
        let rest = frame.strip_prefix(&[FRAME_RESP]).ok_or_else(bad)?;
        let (n, mut body) = rest.split_first_chunk::<8>().ok_or_else(bad)?;
        let first = u64::from_be_bytes(*n);
        if self.last_recv.is_some_and(|last| first <= last) {
            return Err(bad());
        }
        let mut plain = Zeroizing::new(Vec::with_capacity(body.len()));
        let mut records = 0u64;
        while !body.is_empty() {
            let (len, rest) = body.split_first_chunk::<2>().ok_or_else(bad)?;
            let len = usize::from(u16::from_be_bytes(*len));
            let (msg, rest) = rest.split_at_checked(len).ok_or_else(bad)?;
            // every record but the last is full
            if len < 17 || (!rest.is_empty() && len != MAX_MSG) || records as usize == MAX_RECORDS {
                return Err(bad());
            }
            let nonce = first.checked_add(records).ok_or_else(bad)?;
            plain.extend_from_slice(&open(&self.recv, nonce, &[], msg)?);
            records += 1;
            body = rest;
        }
        if records == 0 {
            return Err(bad());
        }
        self.last_recv = Some(first + records - 1);
        Ok(plain)
    }
}

/// The server's half, for the fake server.
#[cfg(test)]
pub(crate) mod responder {
    use super::*;
    use aws_lc_rs::kem::EncapsulationKey;

    const EK_LEN: usize = 1568;
    const HEAD: usize = 64 + EK_LEN;

    pub fn is_from(psk: &Key, msg1: &[u8]) -> bool {
        let nd: &Key = msg1[..32].try_into().unwrap();
        who(psk, nd) == msg1[32..64]
    }

    pub fn open_hello(psk: &Key, msg1: &[u8]) -> Vec<u8> {
        let nd: &Key = msg1[..32].try_into().unwrap();
        let ad = [PROLOGUE, &msg1[..HEAD]].concat();
        let hello = open(&hello_key(psk, nd), 0, &ad, &msg1[HEAD..]);
        hello.unwrap().to_vec()
    }

    /// `msg2`, the session's hash, and the keys from and to the device.
    pub fn respond(psk: &Key, msg1: &[u8], ns: &Key, welcome: &[u8]) -> (Vec<u8>, Key, Key, Key) {
        let ek = EncapsulationKey::new(&ML_KEM_1024, &msg1[64..HEAD]).unwrap();
        let (ct, ss) = ek.encapsulate().unwrap();
        let head = [&ns[..], ct.as_ref()].concat();
        let keys = SessionKeys::new(psk, ss.as_ref().try_into().unwrap(), msg1, &head);
        let sealed = seal(&keys.welcome, 0, &keys.transcript, welcome).unwrap();
        let hash = sha256(&[&keys.transcript, &sealed]);
        ([head, sealed].concat(), hash, *keys.up, *keys.down)
    }

    pub fn seal_record(key: &Key, n: u64, plain: &[u8]) -> Vec<u8> {
        seal(key, n, &[], plain).unwrap()
    }

    pub fn open_record(key: &Key, n: u64, sealed: &[u8]) -> Option<Vec<u8>> {
        open(key, n, &[], sealed).ok().map(|p| p.to_vec())
    }
}

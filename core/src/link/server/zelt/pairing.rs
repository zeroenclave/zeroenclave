//! Pairing QR and comparison strings (crypto §6.9.5, §6.9.7).

use super::keys::{server_fp, sha256};
use crate::cbor::{self, Value};

const PREFIX: &str = "ZELP1:";
const CHECK: &[u8] = b"zeroenclave v1 pair-checksum";
const CHECK_LEN: usize = 4;
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const MAX_ADDRESSES: usize = 8;
const MAX_PINS: usize = 4;

/// Who the server is and where to find it. Holds no secret: `pk` is only its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    pub pk: [u8; 32],
    /// `https://host[:port]`, in the order to try them.
    pub addresses: Vec<String>,
    /// SHA-256 of the SubjectPublicKeyInfo of accepted self-signed certificates.
    pub pins: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingCode {
    pub server: Server,
    /// Secret until it is used up: it stands for both ends of the first connection.
    pub token: [u8; 32],
}

/// Crockford Base32, zero-padded to a multiple of 5 bits.
pub(super) fn crockford(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 8 / 5 + 1);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn crockford_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.chars().filter(|c| !matches!(c, ' ' | '-')) {
        let c = match c.to_ascii_uppercase() {
            'I' | 'L' => '1',
            'O' => '0',
            c => c,
        };
        let v = ALPHABET.iter().position(|&a| char::from(a) == c)?;
        acc = (acc << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // at most 4 padding bits, all zero
    (bits < 5 && acc == 0).then_some(out)
}

/// `https://host[:port]` and nothing else.
pub fn valid_address(url: &str) -> bool {
    let Some(host) = url.strip_prefix("https://") else {
        return false;
    };
    let (name, port) = match host.rsplit_once(':') {
        // not the colons inside an IPv6 literal
        Some((name, port)) if !port.contains(']') => (name, Some(port)),
        _ => (host, None),
    };
    let port_ok = port.is_none_or(|p| {
        p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|p| p > 0)
    });
    let v6 = name.starts_with('[') && name.ends_with(']') && name.len() > 4;
    let name_ok = if v6 {
        name[1..name.len() - 1]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
    } else {
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    };
    url.len() <= 261 && port_ok && name_ok
}

/// What somebody types as the address of a server: `192.168.1.20`, `link.example.org:8444`, with
/// or without `https://`.
pub fn typed_address(text: &str) -> Option<String> {
    let text = text.trim().trim_end_matches('/').to_ascii_lowercase();
    let host = text.strip_prefix("https://").unwrap_or(&text);
    let url = format!("https://{host}");
    valid_address(&url).then_some(url)
}

/// A typed pairing code: 20 characters, in any case, with or without separators. The server
/// draws from 30 characters (98 bits, crypto §6.9.7) and never uses `0`, `1`, `I`, `L`, `O`,
/// `U`; read here as Crockford Base32 does, such a character simply makes the code wrong.
pub fn typed_code(text: &str) -> Option<String> {
    let code: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| match c.to_ascii_uppercase() {
            'I' | 'L' => '1',
            'O' => '0',
            c => c,
        })
        .collect();
    let known = |c: char| ALPHABET.iter().any(|a| char::from(*a) == c);
    (code.len() == 20 && code.chars().all(known)).then_some(code)
}

fn list<T>(v: Option<&Value>, max: usize, item: impl Fn(&Value) -> Option<T>) -> Option<Vec<T>> {
    let a = v?.as_array().filter(|a| a.len() <= max)?;
    a.iter().map(item).collect()
}

/// Reads what the admin page or another device shows. `None` for anything else.
pub fn parse(text: &str) -> Option<PairingCode> {
    let text = text.trim();
    let prefix = text.get(..PREFIX.len())?;
    if !prefix.eq_ignore_ascii_case(PREFIX) || text.len() > 4096 {
        return None;
    }
    let raw = crockford_decode(&text[PREFIX.len()..])?;
    let (payload, check) = raw.split_at_checked(raw.len().checked_sub(CHECK_LEN)?)?;
    if sha256(&[CHECK, payload])[..CHECK_LEN] != *check {
        return None;
    }
    let v = cbor::decode(payload).ok()?;
    if v.get("v")?.as_u64()? != 2 {
        return None;
    }
    let addresses = list(v.get("a"), MAX_ADDRESSES, |a| {
        a.as_str().filter(|a| valid_address(a)).map(str::to_owned)
    })?;
    if addresses.is_empty() {
        return None;
    }
    Some(PairingCode {
        server: Server {
            pk: v.get("k")?.as_bytes()?.try_into().ok()?,
            addresses,
            pins: list(v.get("c"), MAX_PINS, |c| c.as_bytes()?.try_into().ok())?,
        },
        token: v.get("t")?.as_bytes()?.try_into().ok()?,
    })
}

/// The QR text this device shows to let another one in (`invite`, API §7.6).
pub fn encode(code: &PairingCode) -> crate::Result<String> {
    let s = &code.server;
    let payload = cbor::encode(&Value::map([
        ("v", Value::Uint(2)),
        ("k", Value::bytes(&s.pk)),
        (
            "a",
            Value::Array(s.addresses.iter().map(|a| Value::text(a)).collect()),
        ),
        (
            "c",
            Value::Array(s.pins.iter().map(|p| Value::bytes(p)).collect()),
        ),
        ("t", Value::bytes(&code.token)),
    ]))?;
    let check = sha256(&[CHECK, &payload]);
    let raw = [&payload[..], &check[..CHECK_LEN]].concat();
    Ok(format!("{PREFIX}{}", crockford(&raw)))
}

/// `XXXX-XXXX-XXXX-XXXX`, shown on the admin page and in the app.
pub fn comparison(server_pk: &[u8; 32]) -> String {
    let s = crockford(&server_fp(server_pk)[..10]);
    [&s[..4], &s[4..8], &s[8..12], &s[12..]].join("-")
}

/// `XXXX·XXXX`: this device in the list of the admin page.
pub fn device_short(device_pk: &[u8; 32]) -> String {
    let s = crockford(&super::keys::device_fp(device_pk)[..5]);
    format!("{}·{}", &s[..4], &s[4..])
}

#!/usr/bin/env python3
"""ZELT v1 (Zero Enclave Link Transport): pairing, tunnel and access proof between app and
Enclave Link Server (crypto §6.9.4 to §6.9.7), from scratch.

Standard library only, with its own ChaCha20-Poly1305, HKDF and ML-KEM-1024, so that it shares no
code with the app or the server. Not for production: nothing here runs in constant time. `zelt.py` checks zelt.json, `zelt.py write`
creates it.
"""

import hashlib
import hmac
import json
import struct
import sys
from pathlib import Path

FILE = Path(__file__).resolve().parent / "zelt.json"
PROLOGUE = b"ZELT v1"
MAX_PLAIN = 65519


def label(x: str) -> bytes:
    return b"zeroenclave v1 " + x.encode()


def sha(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


def mac(key: bytes, *parts: bytes) -> bytes:
    return hmac.new(key, b"".join(parts), hashlib.sha256).digest()


def hkdf(ikm: bytes, salt: bytes, info: bytes, n: int = 32) -> bytes:
    prk, out, last, i = mac(salt or bytes(32), ikm), b"", b"", 1
    while len(out) < n:
        last = mac(prk, last, info, bytes([i]))
        out, i = out + last, i + 1
    return out[:n]


# --- ChaCha20-Poly1305 (RFC 8439) ----------------------------------------------------

def block(key: bytes, counter: int, nonce: bytes) -> bytes:
    start = [*struct.unpack("<4I", b"expand 32-byte k"), *struct.unpack("<8I", key), counter,
             *struct.unpack("<3I", nonce)]
    s = start[:]

    def quarter(a, b, c, d):
        for x, y, z, r in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            s[x] = (s[x] + s[y]) & 0xFFFFFFFF
            v = s[z] ^ s[x]
            s[z] = ((v << r) | (v >> (32 - r))) & 0xFFFFFFFF

    for _ in range(10):
        for q in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                  (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            quarter(*q)
    return struct.pack("<16I", *((x + y) & 0xFFFFFFFF for x, y in zip(s, start)))


def poly1305(key: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    acc = 0
    for i in range(0, len(msg), 16):
        acc = (acc + int.from_bytes(msg[i:i + 16] + b"\x01", "little")) * r % ((1 << 130) - 5)
    return ((acc + int.from_bytes(key[16:], "little")) & ((1 << 128) - 1)).to_bytes(16, "little")


def seal(key: bytes, n: int, ad: bytes, plain: bytes) -> bytes:
    nonce = bytes(4) + n.to_bytes(8, "little")
    stream = b"".join(block(key, 1 + i, nonce) for i in range((len(plain) + 63) // 64))
    ct = bytes(a ^ b for a, b in zip(plain, stream))
    pad = lambda x: bytes(-len(x) % 16)
    sizes = struct.pack("<QQ", len(ad), len(ct))
    return ct + poly1305(block(key, 0, nonce)[:32], ad + pad(ad) + ct + pad(ct) + sizes)


def rfc8439() -> None:
    key = bytes(range(0x80, 0xA0))
    nonce = bytes.fromhex("070000004041424344454647")
    ks = block(key, 0, nonce)[:32]
    assert ks.hex() == "7bac2b252db447af09b67a55a4e955840ae1d6731075d9eb2a9375783ed553ff"
    tag = poly1305(bytes.fromhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"),
                   b"Cryptographic Forum Research Group")
    assert tag.hex() == "a8061dc1305136c6c22b8baf0c0127a9"


# --- ML-KEM-1024 (FIPS 203) -----------------------------------------------------------

Q, K, DU, DV = 3329, 4, 11, 5
BITREV = [int(f"{i:07b}"[::-1], 2) for i in range(128)]
ZETA = [pow(17, b, Q) for b in BITREV]
GAMMA = [pow(17, 2 * b + 1, Q) for b in BITREV]


def ntt(f: list, inverse: bool = False) -> list:
    f = f[:]
    i = 127 if inverse else 1
    for length in ((2, 4, 8, 16, 32, 64, 128) if inverse else (128, 64, 32, 16, 8, 4, 2)):
        for start in range(0, 256, 2 * length):
            z = ZETA[i]
            i += -1 if inverse else 1
            for j in range(start, start + length):
                a, b = f[j], f[j + length]
                if inverse:
                    f[j], f[j + length] = (a + b) % Q, z * (b - a) % Q
                else:
                    f[j], f[j + length] = (a + z * b) % Q, (a - z * b) % Q
    return [x * 3303 % Q for x in f] if inverse else f


def dot(xs: list, ys: list) -> list:
    """Sum of products in the NTT domain."""
    out = [0] * 256
    for f, g in zip(xs, ys):
        for i in range(128):
            a, b, c, d = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
            out[2 * i] = (out[2 * i] + a * c + b * d * GAMMA[i]) % Q
            out[2 * i + 1] = (out[2 * i + 1] + a * d + b * c) % Q
    return out


def add(*fs: list) -> list:
    return [sum(x) % Q for x in zip(*fs)]


def pack(f: list, d: int) -> bytes:
    return sum(x << (d * i) for i, x in enumerate(f)).to_bytes(32 * d, "little")


def unpack(b: bytes, d: int) -> list:
    n = int.from_bytes(b, "little")
    return [n >> (d * i) & ((1 << d) - 1) for i in range(256)]


def compress(f: list, d: int) -> list:
    return [((x << d) + Q // 2) // Q % (1 << d) for x in f]


def decompress(f: list, d: int) -> list:
    return [(x * Q + (1 << (d - 1))) >> d for x in f]


def sample_ntt(seed: bytes) -> list:
    raw, out = hashlib.shake_128(seed).digest(168 * 12), []
    for i in range(0, len(raw), 3):
        a, b, c = raw[i:i + 3]
        out += [x for x in (a | (b & 15) << 8, b >> 4 | c << 4) if x < Q]
    assert len(out) >= 256
    return out[:256]


def noise(seed: bytes, n: int) -> list:
    """Centred binomial distribution with eta = 2."""
    bits = unpack(hashlib.shake_256(seed + bytes([n])).digest(128), 4)
    return [((x & 1) + (x >> 1 & 1) - (x >> 2 & 1) - (x >> 3)) % Q for x in bits]


def matrix(rho: bytes) -> list:
    return [[sample_ntt(rho + bytes([j, i])) for j in range(K)] for i in range(K)]


def kem_encrypt(ek: bytes, m: bytes, r: bytes) -> bytes:
    t = [unpack(ek[384 * i:384 * (i + 1)], 12) for i in range(K)]
    a = matrix(ek[384 * K:])
    y = [ntt(noise(r, i)) for i in range(K)]
    u = [add(ntt(dot([a[j][i] for j in range(K)], y), True), noise(r, K + i)) for i in range(K)]
    v = add(ntt(dot(t, y), True), noise(r, 2 * K), decompress(unpack(m, 1), 1))
    return b"".join(pack(compress(x, DU), DU) for x in u) + pack(compress(v, DV), DV)


def kem_keygen(d: bytes, z: bytes) -> tuple:
    g = hashlib.sha3_512(d + bytes([K])).digest()
    rho, sigma = g[:32], g[32:]
    a = matrix(rho)
    s = [ntt(noise(sigma, i)) for i in range(K)]
    t = [add(dot(a[i], s), ntt(noise(sigma, K + i))) for i in range(K)]
    ek = b"".join(pack(x, 12) for x in t) + rho
    return ek, b"".join(pack(x, 12) for x in s) + ek + hashlib.sha3_256(ek).digest() + z


def kem_encaps(ek: bytes, m: bytes) -> tuple:
    g = hashlib.sha3_512(m + hashlib.sha3_256(ek).digest()).digest()
    return g[:32], kem_encrypt(ek, m, g[32:])


def kem_decaps(dk: bytes, ct: bytes) -> bytes:
    s, ek, h, z = dk[:384 * K], dk[384 * K:768 * K + 32], dk[768 * K + 32:768 * K + 64], dk[-32:]
    u = [ntt(decompress(unpack(ct[32 * DU * i:32 * DU * (i + 1)], DU), DU)) for i in range(K)]
    v = decompress(unpack(ct[32 * DU * K:], DV), DV)
    w = ntt(dot([unpack(s[384 * i:384 * (i + 1)], 12) for i in range(K)], u), True)
    m = pack(compress([(x - y) % Q for x, y in zip(v, w)], 1), 1)
    g = hashlib.sha3_512(m + h).digest()
    return g[:32] if kem_encrypt(ek, m, g[32:]) == ct else hashlib.shake_256(z + ct).digest(32)


# --- deterministic CBOR, as far as needed here ----------------------------------------

def cbor(x) -> bytes:
    def head(major: int, n: int) -> bytes:
        for limit, code, size in ((24, None, 0), (1 << 8, 24, 1), (1 << 16, 25, 2), (1 << 32, 26, 4), (1 << 64, 27, 8)):
            if n < limit:
                return bytes([major << 5 | (n if code is None else code)]) + (n.to_bytes(size, "big") if size else b"")
        raise ValueError(n)

    if isinstance(x, bool):
        return b"\xf5" if x else b"\xf4"
    if isinstance(x, int):
        return head(0, x)
    if isinstance(x, bytes):
        return head(2, len(x)) + x
    if isinstance(x, str):
        return head(3, len(x.encode())) + x.encode()
    pairs = sorted((cbor(k), cbor(v)) for k, v in x.items())
    return head(5, len(pairs)) + b"".join(k + v for k, v in pairs)


class Seeded:
    """SHA-256(seed || u64_be(counter)) blocks, as in check.py."""

    def __init__(self, seed: bytes):
        self.seed, self.n, self.buf = seed, 0, b""

    def read(self, n: int) -> bytes:
        while len(self.buf) < n:
            self.buf += sha(self.seed, self.n.to_bytes(8, "big"))
            self.n += 1
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


# --- the protocol ---------------------------------------------------------------------

def handshake(psk: bytes, rng: "Seeded", welcome: bytes) -> dict:
    hello = cbor({"v": 1})
    nd, ns, d, z, m = (rng.read(32) for _ in range(5))
    ek, dk = kem_keygen(d, z)
    ss, ct = kem_encaps(ek, m)
    assert kem_decaps(dk, ct) == ss
    head = nd + mac(hkdf(psk, b"", label("zelt-who")), nd) + ek
    msg1 = head + seal(hkdf(psk, nd, label("zelt-hello")), 0, PROLOGUE + head, hello)
    th = sha(PROLOGUE, msg1, ns, ct)
    keys = hkdf(psk + ss, th, label("zelt-keys"), 96)
    sealed = seal(keys[:32], 0, th, welcome)
    return {"psk": psk, "nd": nd, "ns": ns, "ek": ek, "dk": dk, "ct": ct, "ss": ss, "hello": hello,
            "welcome": welcome, "msg1": msg1, "msg2": ns + ct + sealed, "hash": sha(th, sealed), "key_up": keys[32:64], "key_down": keys[64:]}


def records(key: bytes, first: int, plain: bytes) -> bytes:
    out = b""
    for i in range(0, len(plain), MAX_PLAIN):
        m = seal(key, first + i // MAX_PLAIN, b"", plain[i:i + MAX_PLAIN])
        out += len(m).to_bytes(2, "big") + m
    return out


def vectors() -> dict:
    rng = Seeded(b"zelt-vectors")
    server_key, device_key, token, access = (rng.read(32) for _ in range(4))
    code = "0123456789ABCDEFGHJK"
    server_id = hkdf(server_key, b"", label("zelt-server-id"))
    sid = rng.read(8)
    welcome = cbor({"v": 1, "sid": sid, "now": 1796083200000, "srv": server_id})
    token_key, code_key = hkdf(token, b"", label("zelt-pair")), hkdf(code.encode(), b"", label("zelt-pair-code"))
    cases = {name: handshake(psk, rng, welcome)
             for name, psk in (("paired", device_key), ("token", token_key), ("code", code_key))}
    enroll = cbor({"op": "enroll", "key": device_key})
    for name in ("token", "code"):
        cases[name]["enroll"] = b"\x03" + sid + bytes(8) + records(cases[name]["key_up"], 0, enroll)
    c = cases["paired"]
    long = cbor({"op": "x", "data": Seeded(b"zelt-long").read(MAX_PLAIN + 100)})
    requests, responses = [], []
    for n, plain in ((0, cbor({"op": "info"})), (5, cbor({"op": "stat", "from": 0, "n": 2})), (7, long)):
        frame = b"\x03" + sid + n.to_bytes(8, "big") + records(c["key_up"], n, plain)
        requests.append({"n": n, "plain_sha256": sha(plain), "plain_len": len(plain), "frame_sha256": sha(frame),
                         **({"plain": plain, "frame": frame} if len(plain) < 100 else {})})
    for n, plain in ((0, cbor({"now": 1, "ok": {}})), (1, cbor({"now": 2, "err": 7}))):
        responses.append({"n": n, "plain": plain, "frame": b"\x04" + n.to_bytes(8, "big") + records(c["key_down"], n, plain)})
    return {
        "comment": "ZELT v1, crypto §6.9.4 to §6.9.7. Long request: CBOR {op: x, data: Seeded(zelt-long)}.",
        "prologue": PROLOGUE, "server_key": server_key, "server_id": server_id, "device_key": device_key,
        "device_id": hkdf(device_key, b"", label("zelt-device-id")), "token": token, "token_key": token_key,
        "code": code, "code_key": code_key, "cases": cases, "sid": sid, "requests": requests, "responses": responses,
        "access_key": access, "access_proof": mac(access, label("zelt-access-proof"), c["hash"]),
    }


def plain_json(x):
    if isinstance(x, bytes):
        return x.hex()
    if isinstance(x, dict):
        return {k: plain_json(v) for k, v in x.items()}
    return [plain_json(v) for v in x] if isinstance(x, list) else x


def fips203() -> None:
    """Case 51 of NIST's key generation vectors for ML-KEM-1024 (ACVP), and a refused ciphertext."""
    ek, dk = kem_keygen(bytes.fromhex("7c8871d318c2c067887104c7e51c86d10f91ce1ebbfdc1c05584468e878d1114"),
                        bytes.fromhex("ef0634e59c78932b723a17fd4053a08b61ceaa9abef3b2b16e0d4babee33a2a0"))
    assert sha(ek).hex() == "0dd1df69dfe2385da4c63d10126fac981f52e36658bdc95e1c718c6a34294fc7"
    assert sha(dk).hex() == "f0b9dd13cd09c85eccf703eb9df8f5e9576d21a8c6e30225e18c0021384d043f"
    ss, ct = kem_encaps(ek, bytes(32))
    assert kem_decaps(dk, ct) == ss != kem_decaps(dk, bytes([ct[0] ^ 1]) + ct[1:])


if __name__ == "__main__":
    rfc8439()
    fips203()
    text = json.dumps(plain_json(vectors()), indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    if sys.argv[1:] == ["write"]:
        FILE.write_text(text)
    assert FILE.read_text() == text, "zelt.json differs"
    print("zelt.json: ok")

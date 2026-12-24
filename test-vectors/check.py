#!/usr/bin/env python3
"""Independent verifier for the vectors in this directory (does not use the Rust core)."""

import hashlib
import json
import re
import sys
import unicodedata
from pathlib import Path

import cbor2
from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

HERE = Path(__file__).resolve().parent
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
PREFIX = b"zeroenclave v1 "


def hkdf(ikm: bytes, vault_id: bytes, label: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=vault_id, info=PREFIX + label.encode()
    ).derive(ikm)


def checksum(key: bytes) -> bytes:
    return hashlib.sha256(PREFIX + b"recovery-checksum" + key).digest()[:3]


def b32_encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    bits = len(data) * 8
    assert bits % 5 == 0
    syms = [ALPHABET[(n >> (bits - 5 * (i + 1))) & 31] for i in range(bits // 5)]
    return "".join(syms)


def encode(key: bytes) -> str:
    s = b32_encode(key + checksum(key))
    return "-".join(s[i : i + 4] for i in range(0, len(s), 4))


class DecodeError(Exception):
    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


def decode(text: str) -> bytes:
    syms = []
    for ch in text:
        if ch in " -":
            continue
        ch = ch.upper() if ch.isascii() else ch
        ch = {"I": "1", "L": "1", "O": "0"}.get(ch, ch)
        if len(ch) != 1 or ch not in ALPHABET:
            raise DecodeError("format")
        syms.append(ch)
    if len(syms) != 56:
        raise DecodeError("format")
    n = 0
    for ch in syms:
        n = (n << 5) | ALPHABET.index(ch)
    payload = n.to_bytes(35, "big")
    key, tag = payload[:32], payload[32:]
    if checksum(key) != tag:
        raise DecodeError("checksum")
    return key


def check_kdf(count: int) -> int:
    cases = json.loads((HERE / "kdf.json").read_text(encoding="utf-8"))["cases"]
    masters = {}
    for c in cases:
        raw = bytes.fromhex(c["password_utf8_hex"])
        password = unicodedata.normalize("NFC", raw.decode("utf-8")).encode("utf-8")
        salt, vault_id = bytes.fromhex(c["salt"]), bytes.fromhex(c["vault_id"])
        mk = hash_secret_raw(
            secret=password,
            salt=salt,
            time_cost=c["t"],
            memory_cost=c["m_kib"],
            parallelism=c["p"],
            hash_len=32,
            type=Type.ID,
            version=19,
        )
        expected = {
            "master_key": mk,
            "password_kek": hkdf(mk, vault_id, "password-kek"),
            "duress_tag": hkdf(mk, vault_id, "duress-tag"),
            "auth_key": hkdf(mk, vault_id, "auth"),
        }
        for name, value in expected.items():
            assert value.hex() == c[name], f"kdf {c['name']}: {name} mismatch"
            count += 1
        masters[c["name"]] = c["master_key"]
    assert masters["german_nfc"] == masters["german_nfd"], "NFC/NFD keys differ"
    return count


def check_pin(count: int) -> int:
    cases = json.loads((HERE / "pin.json").read_text(encoding="utf-8"))["cases"]
    keys = {}
    for c in cases:
        vault_id = bytes.fromhex(c["vault_id"])
        assert len(c["pin"]) == 6 and c["pin"].isascii() and c["pin"].isdigit(), c["name"]
        pin_secret = hash_secret_raw(
            secret=c["pin"].encode("ascii"),
            salt=vault_id,
            time_cost=3,
            memory_cost=65536,
            parallelism=4,
            hash_len=32,
            type=Type.ID,
            version=19,
        )
        key = hkdf(bytes.fromhex(c["se_secret"]) + pin_secret, vault_id, "pin-key")
        assert key.hex() == c["pin_key"], f"pin {c['name']}: pin_key mismatch"
        keys[c["name"]] = c["pin_key"]
        count += 1
    assert keys["digits"] != keys["digits_other"], "PIN digit does not change the key"
    return count


def check_recovery(count: int) -> int:
    data = json.loads((HERE / "recovery.json").read_text(encoding="utf-8"))
    for c in data["cases"]:
        key, vault_id = bytes.fromhex(c["recovery_key"]), bytes.fromhex(c["vault_id"])
        assert encode(key) == c["encoded"], f"recovery {c['name']}: encoding mismatch"
        assert decode(c["encoded"]) == key, f"recovery {c['name']}: decode mismatch"
        kek = hkdf(key, vault_id, "recovery-kek")
        assert kek.hex() == c["recovery_kek"], f"recovery {c['name']}: kek mismatch"
        count += 1
    for c in data["lenient"]:
        assert decode(c["input"]).hex() == c["recovery_key"], "lenient decode mismatch"
        count += 1
    for c in data["invalid"]:
        try:
            decode(c["input"])
        except DecodeError as e:
            assert e.kind == c["error"], f"invalid {c['input']!r}: got {e.kind}"
            count += 1
        else:
            raise AssertionError(f"invalid {c['input']!r} was accepted")
    return count


class SeededRandom:
    """Stream of SHA-256(seed || u64_be(counter)) blocks, counter from 0."""

    def __init__(self, seed: bytes):
        self.seed, self.counter, self.buf = seed, 0, b""

    def read(self, n: int) -> bytes:
        while len(self.buf) < n:
            self.buf += hashlib.sha256(self.seed + self.counter.to_bytes(8, "big")).digest()
            self.counter += 1
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


def slot_aad(slot_type: int, vault_id: bytes, kdf_block: bytes) -> bytes:
    # The recovery slot (0x02) does not bind kdf_block.
    aad = PREFIX + b"slot" + bytes([slot_type]) + vault_id
    return aad if slot_type == 2 else aad + kdf_block


def build_header(vault_id, kdf, salt, slot1, slot2, slot3, vk) -> bytes:
    m, t, p = kdf
    kdf_block = b"\x01" + m.to_bytes(4, "big") + t.to_bytes(4, "big") + bytes([p]) + salt
    body = b"ZENV" + (1).to_bytes(2, "big") + (0).to_bytes(2, "big") + vault_id + kdf_block
    body += bytes([3])
    for ty, data in ((1, slot1), (2, slot2), (3, slot3)):
        body += bytes([ty]) + len(data).to_bytes(2, "big") + data
    mac = hmac.HMAC(hkdf(vk, vault_id, "header-mac"), hashes.SHA256())
    mac.update(body)
    return body + mac.finalize()


def check_header(count: int) -> int:
    cases = json.loads((HERE / "header.json").read_text(encoding="utf-8"))["cases"]
    for c in cases:
        name = c["name"]
        rng = SeededRandom(c["seed_utf8"].encode())
        vault_id, salt, vk, rk = rng.read(16), rng.read(16), rng.read(32), rng.read(32)
        nonce1, nonce2, slot3 = rng.read(12), rng.read(12), rng.read(32)
        kdf = (c["m_kib"], c["t"], c["p"])
        kdf_block = b"\x01" + kdf[0].to_bytes(4, "big") + kdf[1].to_bytes(4, "big")
        kdf_block += bytes([kdf[2]]) + salt

        def master(pw_hex):
            pw = unicodedata.normalize("NFC", bytes.fromhex(pw_hex).decode("utf-8"))
            return hash_secret_raw(
                secret=pw.encode(),
                salt=salt,
                time_cost=kdf[1],
                memory_cost=kdf[0],
                parallelism=kdf[2],
                hash_len=32,
                type=Type.ID,
                version=19,
            )

        mk = master(c["password_utf8_hex"])
        slot1 = nonce1 + AESGCM(hkdf(mk, vault_id, "password-kek")).encrypt(
            nonce1, vk, slot_aad(1, vault_id, kdf_block)
        )
        slot2 = nonce2 + AESGCM(hkdf(rk, vault_id, "recovery-kek")).encrypt(
            nonce2, vk, slot_aad(2, vault_id, kdf_block)
        )
        header = build_header(vault_id, kdf, salt, slot1, slot2, slot3, vk)
        assert len(header) == 244, f"header {name}: length"
        assert header.hex() == c["header"], f"header {name}: bytes mismatch"
        assert vk.hex() == c["vault_key"], f"header {name}: vault key mismatch"
        assert encode(rk) == c["recovery_key"], f"header {name}: recovery key mismatch"
        count += 3

        tag = hkdf(master(c["duress_password_utf8_hex"]), vault_id, "duress-tag")
        with_duress = build_header(vault_id, kdf, salt, slot1, slot2, tag, vk)
        assert with_duress.hex() == c["header_with_duress"], f"header {name}: duress mismatch"
        count += 1
    return count


def v2_prefix(vault_id: bytes, kdf_block: bytes) -> bytes:
    return b"ZENV" + (2).to_bytes(2, "big") + bytes(2) + vault_id + kdf_block + bytes([8])


def v2_slot(prefix, vault_id, index, pw_wrap, rec_wrap, vk, duress) -> bytes:
    mac = hmac.HMAC(hkdf(vk, vault_id, "header-mac"), hashes.SHA256())
    mac.update(prefix + bytes([index]) + pw_wrap + rec_wrap + (duress if index == 0 else b""))
    return pw_wrap + rec_wrap + mac.finalize()


def free_fillers(vk: bytes, vault_id: bytes) -> tuple[list[bytes], list[bytes]]:
    """free_seed_i and filler_i for slots 1..7 (crypto §6.7.1)."""
    key = hkdf(vk, vault_id, "free-slot")
    seeds, fills = [], []
    for i in range(1, 8):
        m = hmac.HMAC(key, hashes.SHA256())
        m.update(bytes([i]))
        seed = m.finalize()
        seeds.append(seed)
        fills.append(
            HKDFExpand(algorithm=hashes.SHA256(), length=152, info=PREFIX + b"free-slot-fill").derive(seed)
        )
    return seeds, fills


def check_header_v2(count: int) -> int:
    cases = json.loads((HERE / "header-v2.json").read_text(encoding="utf-8"))["cases"]
    for c in cases:
        name = c["name"]
        kdf = (c["m_kib"], c["t"], c["p"])
        rng = SeededRandom(c["seed_utf8"].encode())
        vault_id, salt, vk, rk = rng.read(16), rng.read(16), rng.read(32), rng.read(32)
        n1, n2, duress = rng.read(12), rng.read(12), rng.read(32)
        seeds, rest = free_fillers(vk, vault_id)
        assert [x.hex() for x in seeds] == c["free_seeds"], f"header-v2 {name}: free seeds"
        kdf_block = b"\x01" + kdf[0].to_bytes(4, "big") + kdf[1].to_bytes(4, "big")
        kdf_block += bytes([kdf[2]]) + salt
        prefix = v2_prefix(vault_id, kdf_block)

        def master(pw_hex):
            pw = unicodedata.normalize("NFC", bytes.fromhex(pw_hex).decode("utf-8"))
            return hash_secret_raw(
                secret=pw.encode(), salt=salt, time_cost=kdf[1], memory_cost=kdf[0],
                parallelism=kdf[2], hash_len=32, type=Type.ID, version=19,
            )

        def wraps(mk, key, rkey, na, nb):
            pw = na + AESGCM(hkdf(mk, vault_id, "password-kek")).encrypt(
                na, key, slot_aad(1, vault_id, kdf_block))
            rec = nb + AESGCM(hkdf(rkey, vault_id, "recovery-kek")).encrypt(
                nb, key, slot_aad(2, vault_id, kdf_block))
            return pw, rec

        pw0, rec0 = wraps(master(c["password_utf8_hex"]), vk, rk, n1, n2)
        slot0 = v2_slot(prefix, vault_id, 0, pw0, rec0, vk, duress)
        header = prefix + slot0 + b"".join(rest) + duress
        assert len(header) == 1299, f"header-v2 {name}: length"
        assert header.hex() == c["header"], f"header-v2 {name}: create mismatch"
        assert vk.hex() == c["vault_key"] and encode(rk) == c["recovery_key"], name
        count += 2

        r2 = SeededRandom(c["inner_seed_utf8"].encode())
        ivk, irk, m1, m2 = r2.read(32), r2.read(32), r2.read(12), r2.read(12)
        pw1, rec1 = wraps(master(c["inner_password_utf8_hex"]), ivk, irk, m1, m2)
        slot1 = v2_slot(prefix, vault_id, 1, pw1, rec1, ivk, duress)
        two = prefix + slot0 + slot1 + b"".join(rest[1:]) + duress
        assert two.hex() == c["header_with_inner"], f"header-v2 {name}: inner mismatch"
        assert ivk.hex() == c["inner_vault_key"] and encode(irk) == c["inner_recovery_key"], name
        count += 2

        r5 = SeededRandom(c["inner2_seed_utf8"].encode())
        ivk2, irk2, k1, k2 = r5.read(32), r5.read(32), r5.read(12), r5.read(12)
        pw2, rec2 = wraps(master(c["inner2_password_utf8_hex"]), ivk2, irk2, k1, k2)
        slot2 = v2_slot(prefix, vault_id, 2, pw2, rec2, ivk2, duress)
        three = prefix + slot0 + slot1 + slot2 + b"".join(rest[2:]) + duress
        assert three.hex() == c["header_with_two_inners"], f"header-v2 {name}: second inner"
        assert ivk2.hex() == c["inner2_vault_key"] and encode(irk2) == c["inner2_recovery_key"], name
        count += 2

        tag = hkdf(master(c["duress_password_utf8_hex"]), vault_id, "duress-tag")
        slot0d = v2_slot(prefix, vault_id, 0, pw0, rec0, vk, tag)
        with_duress = prefix + slot0d + slot1 + b"".join(rest[1:]) + tag
        assert with_duress.hex() == c["header_with_inner_and_duress"], f"header-v2 {name}: duress"
        count += 1

        r3 = SeededRandom(c["export_seed_utf8"].encode())
        e_duress = r3.read(32)
        _, e_rest = free_fillers(ivk, vault_id)
        e_slot0 = v2_slot(prefix, vault_id, 0, pw1, rec1, ivk, e_duress)
        export = prefix + e_slot0 + b"".join(e_rest) + e_duress
        assert export.hex() == c["export_header_inner"], f"header-v2 {name}: export mismatch"
        count += 1

        v1 = bytes.fromhex(c["v1_header"])
        v1_vk = bytes.fromhex(c["v1_vault_key"])
        _, m_rest = free_fillers(v1_vk, v1[8:24])
        m_prefix = v2_prefix(v1[8:24], v1[24:50])
        m_slot0 = v2_slot(m_prefix, v1[8:24], 0, v1[54:114], v1[117:177], v1_vk, v1[180:212])
        migrated = m_prefix + m_slot0 + b"".join(m_rest) + v1[180:212]
        assert migrated.hex() == c["migrated"], f"header-v2 {name}: migration mismatch"
        count += 1
    return count


CHUNK = 1 << 20
OBJ_HEADER = 111


def object_plaintext(n: int) -> bytes:
    return bytes(i % 251 for i in range(n))


def seal(vk: bytes, vault_id: bytes, object_id: bytes, kind: int, rng: SeededRandom, pt: bytes) -> bytes:
    dek, dek_nonce, prefix = rng.read(32), rng.read(12), rng.read(7)
    head = b"ZENO" + (1).to_bytes(2, "big") + bytes([kind, 0]) + vault_id + object_id
    head += CHUNK.to_bytes(4, "big") + prefix
    assert len(head) == 51
    wrapped = AESGCM(vk).encrypt(dek_nonce, dek, PREFIX + b"dek" + head)
    header = head + dek_nonce + wrapped
    assert len(header) == OBJ_HEADER
    aad = hashlib.sha256(header).digest()
    chunks = [pt[i : i + CHUNK] for i in range(0, len(pt), CHUNK)] or [b""]
    body = b""
    for i, ch in enumerate(chunks):
        nonce = prefix + i.to_bytes(4, "big") + (b"\x01" if i == len(chunks) - 1 else b"\x00")
        body += AESGCM(dek).encrypt(nonce, ch, aad)
    return header + body


def build_object(c: dict) -> bytes:
    vk, vault_id, object_id = (bytes.fromhex(c[k]) for k in ("vault_key", "vault_id", "object_id"))
    rng = SeededRandom(c["seed_utf8"].encode())
    return seal(vk, vault_id, object_id, c["kind"], rng, object_plaintext(c["plaintext_len"]))


class ObjectError(Exception):
    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


def open_object(f: bytes, vk: bytes, vault_id: bytes, object_id: bytes) -> bytes:
    """Reference reader; raises ObjectError('format' | 'mismatch' | 'corrupt')."""
    if len(f) < OBJ_HEADER:
        raise ObjectError("format")
    h = f[:OBJ_HEADER]
    if h[:4] != b"ZENO" or h[4:6] != b"\x00\x01" or h[6] not in (1, 2) or h[7] != 0:
        raise ObjectError("format")
    if int.from_bytes(h[40:44], "big") != CHUNK:
        raise ObjectError("format")
    if h[8:24] != vault_id or h[24:40] != object_id:
        raise ObjectError("mismatch")
    try:
        dek = AESGCM(vk).decrypt(h[51:63], h[63:], PREFIX + b"dek" + h[:51])
    except InvalidTag:
        raise ObjectError("corrupt")
    body = f[OBJ_HEADER:]
    sealed = CHUNK + 16
    n = -(-len(body) // sealed)
    last = len(body) - (n - 1) * sealed if n else 0
    if n == 0 or last < 16 or (n > 1 and last == 16):
        raise ObjectError("corrupt")
    aad, prefix, out = hashlib.sha256(h).digest(), h[44:51], b""
    for i in range(n):
        nonce = prefix + i.to_bytes(4, "big") + (b"\x01" if i == n - 1 else b"\x00")
        try:
            out += AESGCM(dek).decrypt(nonce, body[i * sealed : (i + 1) * sealed], aad)
        except InvalidTag:
            raise ObjectError("corrupt")
    return out


def check_object(count: int) -> int:
    data = json.loads((HERE / "object.json").read_text())
    cases = {c["name"]: c for c in data["cases"]}
    files = {}
    for name, c in cases.items():
        f = files[name] = build_object(c)
        assert len(f) == c["file_len"], f"object {name}: length"
        assert f[:OBJ_HEADER].hex() == c["header"], f"object {name}: header mismatch"
        assert f[OBJ_HEADER : OBJ_HEADER + 64].hex() == c["body_first64"], f"object {name}: body"
        assert hashlib.sha256(f).hexdigest() == c["file_sha256"], f"object {name}: hash mismatch"
        keys = [bytes.fromhex(c[k]) for k in ("vault_key", "vault_id", "object_id")]
        got = open_object(f, *keys)
        assert got == object_plaintext(c["plaintext_len"]), f"object {name}: plaintext"
        count += 1
    for n in data["invalid"]:
        c = cases[n["case"]]
        f = bytearray(files[n["case"]])
        if n["append_first_chunk"]:
            f += f[OBJ_HEADER : OBJ_HEADER + CHUNK + 16]
        if n["truncate_to"] is not None:
            del f[n["truncate_to"] :]
        if n["xor_offset"] is not None:
            f[n["xor_offset"]] ^= n["xor_value"]
        vk = bytes.fromhex(c["vault_key"])
        vid = bytes.fromhex(n["expect_vault_id"] or c["vault_id"])
        oid = bytes.fromhex(n["expect_object_id"] or c["object_id"])
        try:
            open_object(bytes(f), vk, vid, oid)
        except ObjectError as e:
            assert e.kind == n["error"], f"object invalid {n['name']}: got {e.kind}"
        else:
            raise AssertionError(f"object invalid {n['name']}: accepted")
        count += 1
    return count


def canonical_payload(hexstr: str) -> dict:
    raw = bytes.fromhex(hexstr)
    obj = cbor2.loads(raw)
    assert cbor2.dumps(obj, canonical=True) == raw, "payload is not canonical CBOR"
    return obj


def check_journal_chain(c: dict) -> int:
    vk, vault_id, device = (bytes.fromhex(c[k]) for k in ("vault_key", "vault_id", "device"))
    prev, count = bytes(32), 0
    for s in c["segments"]:
        p = canonical_payload(s["payload"])
        assert p["v"] == 1 and p["device"] == device and p["seq"] == s["seq"], "journal payload header"
        assert p["prev"] == prev == bytes.fromhex(s["prev"]), f"journal seq {s['seq']}: prev"
        assert p["ops"] and all("t" in op for op in p["ops"])
        rng = SeededRandom(s["seed_utf8"].encode())
        object_id = rng.read(16)
        f = seal(vk, vault_id, object_id, 2, rng, bytes.fromhex(s["payload"]))
        assert len(f) == s["file_len"], f"journal seq {s['seq']}: length"
        assert hashlib.sha256(f).hexdigest() == s["file_sha256"], f"journal seq {s['seq']}: hash"
        prev = hashlib.sha256(f).digest()
        count += 1
    return count


ITEM_KINDS = {"photo", "video", "live"}


def fold(segments: list) -> tuple:
    """Independent implementation of vault-format 5.3 including documents (5.2.1)."""
    ops = []
    for s in segments:
        for i, op in enumerate(s["ops"]):
            ops.append((op.get("t", 0), s["device"], s["seq"], i, op))
    ops.sort(key=lambda x: x[:4])
    items, dead, max_t = {}, set(), 0
    albums, dead_albums = {}, set()
    for t, _, _, _, op in ops:
        max_t = max(max_t, t)
        kind, item, album = op.get("op"), op.get("item"), op.get("album")
        if kind in ("item.add", "doc.add"):
            item_kind = "document" if kind == "doc.add" else op["kind"]
            if kind == "item.add" and item_kind not in ITEM_KINDS:
                continue
            if item not in dead and item not in items:
                items[item] = {"kind": item_kind, "objects": dict(op["objects"]), "meta": dict(op["meta"])}
        elif kind == "item.set":
            if item in items:
                v = op["value"]
                if v is None:
                    items[item]["meta"].pop(op["field"], None)
                else:
                    items[item]["meta"][op["field"]] = v
        elif kind == "item.del":
            items.pop(item, None)
            dead.add(item)
            for a in albums.values():
                a["members"].discard(item)
        elif kind in ("album.add", "folder.add"):
            if album not in dead_albums and album not in albums:
                albums[album] = {
                    "kind": "documents" if kind == "folder.add" else "photos",
                    "name": op["name"],
                    "members": set(),
                    "parent": op.get("parent") if kind == "folder.add" else None,
                    "trashed": None,
                }
        elif kind == "album.set":
            a = albums.get(album)
            if a and op["field"] == "parent" and a["kind"] == "documents":
                v = op["value"]
                if v is None or (isinstance(v, bytes) and len(v) == 16):
                    a["parent"] = v
            if a and op["field"] == "trashed" and a["kind"] == "documents":
                v = op["value"]
                if v is None or (isinstance(v, int) and not isinstance(v, bool) and v >= 0):
                    a["trashed"] = v
        elif kind == "album.put":
            a, it = albums.get(album), items.get(item)
            if a and it and (it["kind"] == "document") == (a["kind"] == "documents"):
                a["members"].add(item)
        elif kind == "album.pop":
            if album in albums:
                albums[album]["members"].discard(item)
        elif kind == "album.del":
            albums.pop(album, None)
            dead_albums.add(album)
    for aid, a in albums.items():
        # vault-format 5.2.1: one level only, never a cycle or a third level.
        p = a["parent"]
        pa = albums.get(p) if p is not None else None
        ok = pa is not None and p != aid and a["kind"] == pa["kind"] == "documents" and pa["parent"] is None
        a["effective_parent"] = p if ok else None
    return items, dead, max_t, albums


def check_journal_fold(c: dict) -> int:
    segments = []
    for s in c["segments"]:
        p = canonical_payload(s["payload"])
        assert p["device"].hex() == s["device"] and p["seq"] == s["seq"]
        segments.append(p)
    items, dead, max_t, albums = fold(segments)
    assert max_t == c["max_t"], "journal fold: max_t"
    assert sorted(i.hex() for i in dead) == sorted(c["tombstones"]), "journal fold: tombstones"
    want = {w["item"]: w for w in c["live"]}
    assert sorted(i.hex() for i in items) == sorted(want), "journal fold: live items"
    for iid, it in items.items():
        w = want[iid.hex()]
        assert it["kind"] == w["kind"]
        assert {r: o.hex() for r, o in it["objects"].items()} == w["objects"]
        assert it["meta"] == w["meta"], f"journal fold: meta of {iid.hex()}"
    if "albums" in c:
        want_albums = {a["album"]: a for a in c["albums"]}
        assert sorted(a.hex() for a in albums) == sorted(want_albums), "journal fold: albums"
        for aid, a in albums.items():
            w = want_albums[aid.hex()]
            assert (a["kind"], a["name"]) == (w["kind"], w["name"]), f"journal fold: album {aid.hex()}"
            want_parent = w.get("parent")
            got_parent = a["effective_parent"].hex() if a["effective_parent"] else None
            assert got_parent == want_parent, f"journal fold: parent of {aid.hex()}"
            assert a["trashed"] == w.get("trashed"), f"journal fold: trashed of {aid.hex()}"
            assert sorted(m.hex() for m in a["members"]) == sorted(w["members"]), f"journal fold: members of {aid.hex()}"
    return len(segments)


def note_name(text: str):
    """vault-format 5.2.3: first line that is not blank, cleaned and cut."""
    for line in re.split(r"\r?\n", text):
        line = unicodedata.normalize("NFC", "".join(" " if unicodedata.category(c) == "Cc" else c for c in line))
        name = ""
        for c in line.strip()[:100]:
            if len((name + c).encode()) > 200:
                break
            name += c
        if name.strip():
            return name.rstrip()
    return None


def check_note_names(cases: list) -> int:
    for c in cases:
        assert note_name(c["text"]) == c["name"], f"note name of {c['text']!r}"
    return len(cases)


def check_journal(count: int) -> int:
    data = json.loads((HERE / "journal.json").read_text())
    return (
        count
        + check_journal_chain(data["chain"])
        + check_journal_fold(data["fold"])
        + check_journal_fold(data["documents"])
        + check_journal_fold(data["notes"])
        + check_note_names(data["note_names"])
    )


# HPKE (RFC 9180), base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM.
KEM_SUITE = b"KEM" + (0x0020).to_bytes(2, "big")
HPKE_SUITE = b"HPKE" + (0x0020).to_bytes(2, "big") + (0x0001).to_bytes(2, "big") + (0x0002).to_bytes(2, "big")


def labeled_extract(suite: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return hmac_sha256(salt, b"HPKE-v1" + suite + label + ikm)


def labeled_expand(suite: bytes, prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
    labeled_info = length.to_bytes(2, "big") + b"HPKE-v1" + suite + label + info
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac_sha256(prk, block + labeled_info + bytes([i]))
        out += block
        i += 1
    return out[:length]


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    import hmac as std_hmac

    return std_hmac.new(key, msg, hashlib.sha256).digest()


def x25519_public(sk: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    return X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def hpke_open(sk: bytes, enc: bytes, info: bytes, aad: bytes, ct: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

    dh = X25519PrivateKey.from_private_bytes(sk).exchange(X25519PublicKey.from_public_bytes(enc))
    eae_prk = labeled_extract(KEM_SUITE, b"", b"eae_prk", dh)
    shared = labeled_expand(KEM_SUITE, eae_prk, b"shared_secret", enc + x25519_public(sk), 32)
    psk_id_hash = labeled_extract(HPKE_SUITE, b"", b"psk_id_hash", b"")
    info_hash = labeled_extract(HPKE_SUITE, b"", b"info_hash", info)
    context = b"\x00" + psk_id_hash + info_hash
    secret = labeled_extract(HPKE_SUITE, shared, b"secret", b"")
    key = labeled_expand(HPKE_SUITE, secret, b"key", context, 32)
    nonce = labeled_expand(HPKE_SUITE, secret, b"base_nonce", context, 12)
    return AESGCM(key).decrypt(nonce, ct, aad)


def intruder_open(key_file: bytes, vk: bytes, vault_id: bytes, f: bytes) -> dict:
    assert len(key_file) == 98 and key_file[:4] == b"ZENI" and key_file[4:6] == b"\x00\x01"
    pk, nonce, wrapped = key_file[6:38], key_file[38:50], key_file[50:]
    kek = hkdf(vk, vault_id, "intruder-kek")
    sk = AESGCM(kek).decrypt(nonce, wrapped, PREFIX + b"intruder-key" + vault_id + pk)
    assert x25519_public(sk) == pk
    header = b"ZEIP" + b"\x00\x01" + vault_id
    assert f[:22] == header
    pt = hpke_open(sk, f[22:54], PREFIX + b"intruder-photo" + vault_id, header, f[54:])
    v = cbor2.loads(pt)
    assert v["v"] == 1
    return v


def check_intruder(count: int) -> int:
    data = json.loads((HERE / "intruder.json").read_text())
    assert data["suite"] == {"kem": 32, "kdf": 1, "aead": 2, "mode": 0}
    vk, vault_id = bytes.fromhex(data["vault_key"]), bytes.fromhex(data["vault_id"])
    key_file = bytes.fromhex(data["key_file"])
    # DeriveKeyPair (RFC 9180 §7.1.3) from the fixed ikm gives the wrapped private key.
    dkp_prk = labeled_extract(KEM_SUITE, b"", b"dkp_prk", bytes.fromhex(data["ikm"]))
    sk = labeled_expand(KEM_SUITE, dkp_prk, b"sk", b"", 32)
    assert x25519_public(sk) == key_file[6:38], "intruder: derived public key"
    for c in data["photos"]:
        v = intruder_open(key_file, vk, vault_id, bytes.fromhex(c["file"]))
        assert (v["at"], v["attempt"], v["jpeg"].hex()) == (c["at"], c["attempt"], c["jpeg"]), f"intruder: {c['name']}"
        count += 1
    for c in data["invalid"]:
        try:
            intruder_open(bytes.fromhex(c["key_file"]), vk, vault_id, bytes.fromhex(c["file"]))
        except (InvalidTag, AssertionError, ValueError):
            count += 1
            continue
        raise AssertionError(f"intruder: {c['name']} must fail")
    return count



# Enclave Link (sync.md §4, crypto §6.8): header units, merges, end marker.
UNIT_SLOT, UNIT_DURESS = 51, 1267


def link_unit(h: bytes, u: int) -> bytes:
    at = UNIT_SLOT + 152 * u
    return h[at:at + 152] + (h[UNIT_DURESS:] if u == 0 else b"")


def link_set_unit(h: bytearray, u: int, v: bytes) -> None:
    at = UNIT_SLOT + 152 * u
    h[at:at + 152] = v[:152]
    if u == 0:
        h[UNIT_DURESS:] = v[152:]


def link_keyless(local: bytes, base: bytes, remote: bytes, adopt: bool = False) -> tuple[bytes, list]:
    """Without a key a remote change is held back, never written (since 2026-12-21); a key that
    can check the unit adopts it (`adopt`)."""
    out, conflicts = bytearray(local), []
    for u in range(8):
        l, r, b = link_unit(out, u), link_unit(remote, u), link_unit(base, u)
        if l == r or r == b:
            continue
        if l == b:
            if adopt:
                link_set_unit(out, u, r)
        else:
            conflicts.append(u)
    return bytes(out), conflicts


def link_keyed_slot0(local: bytes, base: bytes, remote: bytes, vk: bytes, vault_id: bytes) -> bytes:
    out, _ = link_keyless(local, base, remote, adopt=True)
    l, r, b = link_unit(local, 0), link_unit(remote, 0), link_unit(base, 0)
    if l == r or r == b or l == b:
        return out
    merged = bytearray(l)
    for lo, hi in ((0, 60), (60, 120), (152, 184)):
        lf, rf, bf = l[lo:hi], r[lo:hi], b[lo:hi]
        merged[lo:hi] = lf if lf == rf or bf == rf else rf if bf == lf else max(lf, rf)
    slot = v2_slot(out[:51], vault_id, 0, bytes(merged[:60]), bytes(merged[60:120]), vk, bytes(merged[152:]))
    out = bytearray(out)
    link_set_unit(out, 0, slot + bytes(merged[152:]))
    return bytes(out)


def check_link(count: int) -> int:
    d = json.loads((HERE / "link.json").read_text())
    vk, vault_id, base = (bytes.fromhex(d[k]) for k in ("vault_key", "vault_id", "base"))
    for u, h in enumerate(d["unit_hashes"]):
        assert hashlib.sha256(link_unit(base, u)).hexdigest() == h, f"link: unit hash {u}"
        count += 1
    for c in d["merges"]:
        local, remote = bytes.fromhex(c["local"]), bytes.fromhex(c["remote"])
        merged, conflicts = link_keyless(local, base, remote)
        assert (merged.hex(), conflicts) == (c["keyless"], c["keyless_conflicts"]), f"link: keyless {c['name']}"
        assert link_keyed_slot0(local, base, remote, vk, vault_id).hex() == c["keyed_slot0"], f"link: keyed {c['name']}"
        count += 2
    m = d["marker"]
    body = b"ZENE" + (1).to_bytes(2, "big") + vault_id + m["at_ms"].to_bytes(8, "big")
    tag = hmac.HMAC(hkdf(vk, vault_id, "link-end"), hashes.SHA256())
    tag.update(body)
    assert (body + tag.finalize()).hex() == m["bytes"], "link: end marker"
    count += 1
    st = d["state"]
    body = b"ZELS" + (1).to_bytes(2, "big") + bytes.fromhex(st["cbor"])
    tag = hmac.HMAC(hkdf(bytes.fromhex(st["device_key"]), bytes.fromhex(st["device_id"]), "link-state"), hashes.SHA256())
    tag.update(body)
    assert (body + tag.finalize()).hex() == st["file"], "link: state MAC"
    count += 1
    for h in d["hellos"]:
        op = {"op": "device.hello", "t": h["t"], "model": h["model"], "at": h["at_ms"]}
        if h["name"] is not None:
            op["name"] = h["name"]
        assert cbor2.dumps(op, canonical=True).hex() == h["cbor"], f"link: device.hello {h['name']}"
        count += 1
    return count


def main() -> int:
    count = check_link(check_intruder(check_journal(check_object(check_header_v2(check_header(check_recovery(check_pin(check_kdf(0)))))))))
    print(f"OK {count} vectors")
    return 0


if __name__ == "__main__":
    sys.exit(main())

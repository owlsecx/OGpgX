from __future__ import annotations

import hashlib
import struct
from typing import Any, Dict, List, Optional, Tuple

from .algos import COMP_ALGOS, CURVE_OIDS, HASH_ALGOS, SYM_ALGOS

class PacketReader:
    """Minimal OpenPGP (RFC 4880 / 9580) packet iterator over bytes."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0
        self.errors: List[str] = []

    def _new_len(self) -> Optional[Tuple[int, bool]]:
        d = self.data
        if self.pos >= len(d):
            return None
        o = d[self.pos]
        if o < 192:
            self.pos += 1
            return o, False
        if o < 224:
            if self.pos + 1 >= len(d):
                return None
            ln = ((o - 192) << 8) + d[self.pos + 1] + 192
            self.pos += 2
            return ln, False
        if o == 255:
            if self.pos + 5 > len(d):
                return None
            ln = struct.unpack(">I", d[self.pos + 1:self.pos + 5])[0]
            self.pos += 5
            return ln, False
        self.pos += 1
        return 1 << (o & 0x1F), True   # partial body length

    def __iter__(self):
        d = self.data
        guard = 0
        while self.pos < len(d) and guard < 10000:
            guard += 1
            start = self.pos
            ctb = d[self.pos]
            if not ctb & 0x80:
                self.errors.append(f"invalid packet tag byte 0x{ctb:02x} at offset {start}")
                return
            self.pos += 1
            if ctb & 0x40:                      # new format
                tag = ctb & 0x3F
                body = b""
                while True:
                    r = self._new_len()
                    if r is None:
                        self.errors.append(f"truncated length at offset {start}")
                        return
                    ln, partial = r
                    body += d[self.pos:self.pos + ln]
                    self.pos += ln
                    if not partial:
                        break
            else:                               # old format
                tag = (ctb >> 2) & 0x0F
                lt = ctb & 0x03
                if lt == 0:
                    ln = d[self.pos] if self.pos < len(d) else 0
                    self.pos += 1
                elif lt == 1:
                    ln = struct.unpack(">H", d[self.pos:self.pos + 2])[0] if self.pos + 2 <= len(d) else 0
                    self.pos += 2
                elif lt == 2:
                    ln = struct.unpack(">I", d[self.pos:self.pos + 4])[0] if self.pos + 4 <= len(d) else 0
                    self.pos += 4
                else:
                    ln = len(d) - self.pos
                body = d[self.pos:self.pos + ln]
                self.pos += ln
            if self.pos > len(d):
                self.errors.append(f"packet tag {tag} at offset {start} truncated")
            yield tag, body, start

PKT_NAMES: Dict[int, str] = {
    1: "PKESK", 2: "Signature", 3: "SKESK", 4: "One-Pass Sig", 5: "Secret Key",
    6: "Public Key", 7: "Secret Subkey", 8: "Compressed", 9: "SymEnc", 10: "Marker",
    11: "Literal", 12: "Trust", 13: "User ID", 14: "Public Subkey", 17: "User Attr",
    18: "SEIPD", 19: "MDC", 20: "AEAD",
}

def _mpi_bits(body: bytes, off: int) -> Tuple[int, int]:
    """Return (bits, new_offset) of an MPI at off."""
    if off + 2 > len(body):
        return 0, len(body)
    bits = struct.unpack(">H", body[off:off + 2])[0]
    return bits, off + 2 + (bits + 7) // 8

def parse_pubkey_body(body: bytes, tag: int) -> Dict[str, Any]:
    """Decode version, creation, algorithm, size/curve, key ID, fingerprint.

    For secret-key packets (tag 5/7) also report the S2K usage octet so we
    can tell whether the key is protected — the secret MPIs are NEVER read
    or decrypted.
    """
    info_: Dict[str, Any] = {"tag": tag, "version": body[0] if body else 0}
    v = info_["version"]
    try:
        if v in (2, 3):
            created, days, algo = struct.unpack(">IHB", body[1:8])
            bits, off = _mpi_bits(body, 8)
            n_bytes = body[10:10 + (bits + 7) // 8]
            _, off = _mpi_bits(body, off)
            info_.update(created=created, algo=algo, bits=bits,
                         expires=(created + days * 86400) if days else None,
                         keyid=n_bytes[-8:].hex().upper() if n_bytes else "",
                         fpr=hashlib.md5(body[10:off]).hexdigest().upper(),  # noqa: S324 — v3 fingerprint definition
                         pub_end=off)
        elif v in (4, 5, 6):
            created = struct.unpack(">I", body[1:5])[0]
            algo = body[5]
            off = 6
            if v in (5, 6):
                off += 4              # key material length
            bits = 0
            curve = ""
            if algo in (1, 2, 3):
                bits, off = _mpi_bits(body, off)
                _, off = _mpi_bits(body, off)
            elif algo == 17:
                bits, off = _mpi_bits(body, off)
                for _ in range(3):
                    _, off = _mpi_bits(body, off)
            elif algo in (16, 20):
                bits, off = _mpi_bits(body, off)
                for _ in range(2):
                    _, off = _mpi_bits(body, off)
            elif algo in (18, 19, 22):
                ol = body[off]
                oid = body[off + 1:off + 1 + ol].hex()
                curve = CURVE_OIDS.get(oid, "oid:" + oid)
                off += 1 + ol
                _, off = _mpi_bits(body, off)
                if algo == 18:
                    kl = body[off] if off < len(body) else 0
                    off += 1 + kl
                bits = {"nistp256": 256, "nistp384": 384, "nistp521": 521,
                        "ed25519": 255, "cv25519": 255, "secp256k1": 256}.get(curve, 0)
            elif algo in (25, 27):
                off += 32
                bits, curve = 255, ("cv25519" if algo == 25 else "ed25519")
            elif algo in (26, 28):
                off += 56 if algo == 26 else 57
                bits, curve = 448, ("cv448" if algo == 26 else "ed448")
            pub = body[:off]
            if v == 4:
                fp = hashlib.sha1(b"\x99" + struct.pack(">H", len(pub)) + pub).hexdigest().upper()  # noqa: S324 — v4 fingerprint definition
                kid = fp[-16:]
            else:
                pre = b"\x9a" if v == 5 else b"\x9b"
                fp = hashlib.sha256(pre + struct.pack(">I", len(pub)) + pub).hexdigest().upper()
                kid = fp[:16]
            info_.update(created=created, algo=algo, bits=bits, curve=curve,
                         keyid=kid, fpr=fp, pub_end=off)
        else:
            info_["error"] = f"unsupported key version {v}"
            return info_
        if tag in (5, 7):
            off = info_.get("pub_end", len(body))
            usage = body[off] if off < len(body) else -1
            info_["s2k_usage"] = usage
            if usage in (254, 255, 253) and off + 1 < len(body):
                p = off + 1
                if v in (5, 6):
                    p += 1                       # count octet
                cipher = body[p] if p < len(body) else 0
                info_["s2k_cipher"] = SYM_ALGOS.get(cipher, str(cipher))
                p += 1
                if usage == 253 and p < len(body):
                    p += 1                       # AEAD algo
                if v in (5, 6):
                    p += 1                       # s2k length
                if p < len(body):
                    mode = body[p]
                    info_["s2k_mode"] = mode
                    if p + 1 < len(body):
                        info_["s2k_hash"] = HASH_ALGOS.get(body[p + 1], str(body[p + 1]))
                    if mode == 3 and p + 10 < len(body):
                        c = body[p + 10]
                        info_["s2k_count"] = (16 + (c & 15)) << ((c >> 4) + 6)
            elif usage not in (0, -1):
                info_["s2k_cipher"] = SYM_ALGOS.get(usage, str(usage))
                info_["s2k_mode"] = -1          # legacy: cipher octet, MD5 key
    except (IndexError, struct.error) as e:
        info_["error"] = f"truncated key packet ({e})"
    return info_

def parse_signature_body(body: bytes) -> Dict[str, Any]:
    """Decode signature version, type, algos and selected subpackets."""
    s: Dict[str, Any] = {"version": body[0] if body else 0}
    try:
        v = s["version"]
        if v == 3:
            s.update(sigtype=body[2], created=struct.unpack(">I", body[3:7])[0],
                     issuer=body[7:15].hex().upper(), pk_algo=body[15], hash=body[16])
            return s
        if v not in (4, 5, 6):
            s["error"] = f"unsupported signature version {v}"
            return s
        s.update(sigtype=body[1], pk_algo=body[2], hash=body[3])
        off = 4
        hl_size = 4 if v == 6 else 2
        hl = int.from_bytes(body[off:off + hl_size], "big")
        hashed = body[off + hl_size:off + hl_size + hl]
        off += hl_size + hl
        ul = int.from_bytes(body[off:off + hl_size], "big")
        unhashed = body[off + hl_size:off + hl_size + ul]
        for area, trusted in ((hashed, True), (unhashed, False)):
            for st, sd in _subpackets(area):
                if st == 2 and trusted and len(sd) >= 4:
                    s["created"] = struct.unpack(">I", sd[:4])[0]
                elif st == 9 and trusted and len(sd) >= 4:
                    s["key_expire"] = struct.unpack(">I", sd[:4])[0]
                elif st == 3 and trusted and len(sd) >= 4:
                    s["sig_expire"] = struct.unpack(">I", sd[:4])[0]
                elif st == 11 and trusted:
                    s["pref_sym"] = [SYM_ALGOS.get(x, str(x)) for x in sd]
                elif st == 21 and trusted:
                    s["pref_hash"] = [HASH_ALGOS.get(x, str(x)) for x in sd]
                elif st == 22 and trusted:
                    s["pref_comp"] = [COMP_ALGOS.get(x, str(x)) for x in sd]
                elif st == 27 and trusted and sd:
                    s["key_flags"] = sd[0]
                elif st == 16 and len(sd) >= 8:
                    s["issuer"] = sd[:8].hex().upper()
                elif st == 33 and len(sd) >= 2:
                    s["issuer_fpr"] = sd[1:].hex().upper()
                elif st == 25 and trusted:
                    s["primary_uid"] = bool(sd and sd[0])
    except (IndexError, struct.error) as e:
        s["error"] = f"truncated signature ({e})"
    return s

def _subpackets(area: bytes):
    p = 0
    guard = 0
    while p < len(area) and guard < 512:
        guard += 1
        o = area[p]
        if o < 192:
            ln, p = o, p + 1
        elif o < 255:
            if p + 1 >= len(area):
                return
            ln, p = ((o - 192) << 8) + area[p + 1] + 192, p + 2
        else:
            if p + 5 > len(area):
                return
            ln, p = struct.unpack(">I", area[p + 1:p + 5])[0], p + 5
        if ln == 0 or p + ln > len(area):
            return
        st = area[p] & 0x7F
        yield st, area[p + 1:p + ln]
        p += ln

def walk_packets(data: bytes) -> Dict[str, Any]:
    """Walk packets and build a structured overview of keys/uids/sigs."""
    pr = PacketReader(data)
    pkts: List[Dict[str, Any]] = []
    keys: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    last_uid = ""
    for tag, body, off in pr:
        entry: Dict[str, Any] = {"tag": tag, "name": PKT_NAMES.get(tag, f"tag{tag}"),
                                 "offset": off, "length": len(body)}
        if tag in (5, 6, 7, 14):
            k = parse_pubkey_body(body, tag)
            k["primary"] = tag in (5, 6)
            k["secret"] = tag in (5, 7)
            k["uids"] = []
            k["sigs"] = []
            entry.update({kk: k.get(kk) for kk in ("version", "algo", "bits", "keyid", "created")})
            if tag in (5, 6):
                cur = k
                cur["subkeys"] = []
                keys.append(cur)
            elif cur is not None:
                cur["subkeys"].append(k)
            else:
                keys.append(k)
            last_target = k
        elif tag == 13:
            last_uid = body.decode("utf-8", errors="replace")
            entry["uid"] = last_uid
            if cur is not None:
                cur["uids"].append(last_uid)
        elif tag == 2:
            sg = parse_signature_body(body)
            sg["uid"] = last_uid
            entry.update({"sigtype": sg.get("sigtype"), "hash": sg.get("hash")})
            if cur is not None:
                tgt = cur["subkeys"][-1] if (cur.get("subkeys") and sg.get("sigtype") in (0x18, 0x28)) else cur
                tgt["sigs"].append(sg)
        pkts.append(entry)
    return {"packets": pkts, "keys": keys, "errors": pr.errors}

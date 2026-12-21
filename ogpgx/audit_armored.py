from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Tuple

from .algos import HASH_ALGOS, is_weak_cipher, is_weak_hash
from .armor import parse_armor
from .config import CONFIG
from .finding import finding
from .packets import walk_packets
from .parse_listing import _key_strength, algo_name, fmt_ts

def audit_armored(text: str, target: str = "key.asc", now: Optional[int] = None) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Audit armored blocks. Returns (findings, key inventory, packet overview)."""
    now = int(now or time.time())
    fs: List[Dict[str, Any]] = []
    inv: List[Dict[str, Any]] = []
    overview: List[Dict[str, Any]] = []
    blocks = parse_armor(text)
    if not blocks:
        raw = text.encode("latin-1", errors="ignore") if isinstance(text, str) else text
        if raw and raw[0] & 0x80:
            blocks = [{"kind": "BINARY", "headers": [], "data": raw,
                       "crc_present": False, "crc_ok": None, "error": ""}]
        else:
            fs.append(finding("GPG-K009", "No ASCII-armored PGP block found.", target=target))
            return fs, inv, overview
    min_bits = int(CONFIG.get("min_rsa_bits", 2048))
    for bi, blk in enumerate(blocks, 1):
        tag = f"{target}#{bi}"
        for hk, hv in blk["headers"]:
            if hk.lower() == "version":
                fs.append(finding("GPG-K001", f"Version: {hv}", hk + ": " + hv, tag))
        if blk["error"]:
            fs.append(finding("GPG-K009", blk["error"], target=tag))
            continue
        if blk["crc_ok"] is False:
            fs.append(finding("GPG-K002", "CRC24 in armor tail does not match payload.",
                              target=tag))
        walk = walk_packets(blk["data"])
        for e in walk["errors"]:
            fs.append(finding("GPG-K009", e, target=tag))
        overview.append({"block": bi, "kind": blk["kind"], "headers": blk["headers"],
                         "crc_ok": blk["crc_ok"], "packets": walk["packets"]})
        for k in walk["keys"]:
            allk = [k] + k.get("subkeys", [])
            uid = k["uids"][0] if k.get("uids") else ""
            prim_exp: Optional[int] = None
            for sg in k.get("sigs", []):
                if sg.get("key_expire") and k.get("created"):
                    prim_exp = k["created"] + sg["key_expire"]
            inv.append({"keyid": k.get("keyid", ""), "fpr": k.get("fpr", ""), "uid": uid,
                        "algo": algo_name(k.get("algo"), k.get("curve", "")),
                        "bits": k.get("bits", 0), "created": fmt_ts(k.get("created")),
                        "expires": fmt_ts(prim_exp), "secret": bool(k.get("secret")),
                        "version": k.get("version"), "subkeys": len(k.get("subkeys", [])),
                        "validity": "", "ownertrust": "",
                        "strength": _key_strength({"algo": k.get("algo"), "bits": k.get("bits", 0),
                                                   "curve": k.get("curve", "")})[0],
                        "status": "expired" if (prim_exp and prim_exp <= now) else "valid"})
            lbl = f"{k.get('keyid', '?')} {uid}".strip()
            if k.get("error"):
                fs.append(finding("GPG-K009", k["error"], lbl, tag))
            if k.get("version") in (2, 3):
                fs.append(finding("GPG-K004", "v3 key packet.", lbl, tag))
            for kk in allk:
                a, b = kk.get("algo", 0), kk.get("bits", 0)
                role = "primary" if kk is k else "subkey " + kk.get("keyid", "")
                if a in (1, 2, 3, 16, 20) and b and b < min_bits:
                    fs.append(finding("GPG-K003", f"{algo_name(a)} {b}-bit {role}.", lbl, tag))
                elif a == 17:
                    fs.append(finding("GPG-K003", f"DSA {b}-bit {role} (deprecated).", lbl, tag,
                                      severity="high" if b < 2048 else "medium"))
                elif kk.get("curve", "").startswith("oid:") or kk.get("curve") == "secp256k1":
                    fs.append(finding("GPG-K003", f"Uncommon curve {kk.get('curve')} on {role}.",
                                      lbl, tag, severity="low"))
                if kk.get("secret"):
                    u = kk.get("s2k_usage", -1)
                    if u == 0:
                        fs.append(finding("GPG-K005", f"{role} secret material is stored in the "
                                          "clear (S2K usage 0).", lbl, tag))
                    elif u != -1:
                        weak = []
                        if kk.get("s2k_mode") in (0, 1, -1):
                            weak.append(f"S2K mode {kk.get('s2k_mode')}")
                        if kk.get("s2k_hash") in ("MD5", "SHA1", "RIPEMD160") and kk.get("s2k_mode") != 3:
                            weak.append(f"hash {kk.get('s2k_hash')}")
                        if is_weak_cipher(str(kk.get("s2k_cipher", ""))):
                            weak.append(f"cipher {kk.get('s2k_cipher')}")
                        if kk.get("s2k_count") and kk["s2k_count"] < 1000000:
                            weak.append(f"count {kk['s2k_count']:,}")
                        if weak:
                            fs.append(finding("GPG-K010", f"{role}: " + ", ".join(weak) + ".", lbl, tag))
                for sg in kk.get("sigs", []):
                    if sg.get("hash") in (1, 2, 3):
                        fs.append(finding("GPG-K006", f"Sig type 0x{int(sg.get('sigtype') or 0):02x} "
                                          f"uses {HASH_ALGOS.get(sg['hash'])}.", lbl, tag))
                        break
            seen_pref = False
            for sg in k.get("sigs", []):
                if seen_pref:
                    break
                bad = [x for x in sg.get("pref_sym", []) if is_weak_cipher(x)]
                badh = [x for x in sg.get("pref_hash", []) if is_weak_hash(x)]
                if bad or badh:
                    first_bad = (sg.get("pref_hash") or [""])[0] in ("SHA1", "MD5") or \
                                (sg.get("pref_sym") or [""])[0] in ("3DES", "CAST5", "IDEA")
                    fs.append(finding("GPG-K007", "Advertised preferences include "
                                      + ", ".join(bad + badh) + ".", lbl, tag,
                                      severity="medium" if first_bad else None))
                    seen_pref = True
            if prim_exp and prim_exp <= now:
                fs.append(finding("GPG-K008", f"Expired on {fmt_ts(prim_exp)}.", lbl, tag))
            elif not prim_exp and k.get("version") in (4, 5, 6) and k.get("sigs"):
                fs.append(finding("GPG-K011", "No key-expiration subpacket in self-signatures.",
                                  lbl, tag))
    return fs, inv, overview

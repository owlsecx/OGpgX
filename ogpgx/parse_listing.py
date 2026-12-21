from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .algos import GOOD_CURVES, PK_ALGOS

_VALIDITY: Dict[str, str] = {
    "o": "unknown(new)", "i": "invalid", "d": "disabled", "r": "revoked",
    "e": "expired", "-": "unknown", "q": "undefined", "n": "never",
    "m": "marginal", "f": "full", "u": "ultimate", "w": "well-known",
    "s": "special", "": "",
}

_KEY_RECS = {"pub", "sec", "sub", "ssb", "crt", "crs"}

def _ts(field: str) -> Optional[int]:
    """Colon listing timestamps: epoch seconds or ISO 8601 (YYYYMMDDTHHMMSS)."""
    f = (field or "").strip()
    if not f:
        return None
    if f.isdigit():
        try:
            return int(f)
        except ValueError:
            return None
    m = re.match(r"^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})$", f)
    if m:
        try:
            return int(datetime(*[int(x) for x in m.groups()], tzinfo=timezone.utc).timestamp())
        except ValueError:
            return None
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})$", f)
    if m:
        try:
            return int(datetime(*[int(x) for x in m.groups()], tzinfo=timezone.utc).timestamp())
        except ValueError:
            return None
    return None

def fmt_ts(t: Optional[int]) -> str:
    if not t:
        return "-"
    try:
        return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%d")
    except (OverflowError, OSError, ValueError):
        return "?"

def algo_name(algo: Any, curve: str = "") -> str:
    try:
        a = int(algo)
    except (TypeError, ValueError):
        return str(algo or "?")
    n = PK_ALGOS.get(a, f"algo{a}")
    return f"{n}/{curve}" if curve else n

def _unescape_colon(s: str) -> str:
    """Decode the \\xNN escapes used in colon listings."""
    return re.sub(r"\\x([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), s or "")

def parse_colon_listing(text: str) -> List[Dict[str, Any]]:
    """Parse a colon listing into a list of primary-key dicts with subkeys/uids.

    Tolerates: missing trailing fields, blank lines, non-colon noise
    (e.g. '/home/u/.gnupg/pubring.kbx' headers), CRLF, tru: records.
    """
    keys: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    last_key: Optional[Dict[str, Any]] = None
    for no, raw in enumerate((text or "").splitlines(), 1):
        line = raw.rstrip("\r\n")
        if ":" not in line:
            continue
        f = line.split(":")
        rec = f[0].strip().lower()
        f += [""] * (21 - len(f))
        if rec in _KEY_RECS:
            k: Dict[str, Any] = {
                "type": rec, "validity": f[1], "bits": int(f[2]) if f[2].isdigit() else 0,
                "algo": int(f[3]) if f[3].isdigit() else 0, "keyid": f[4].upper(),
                "created": _ts(f[5]), "expires": _ts(f[6]), "ownertrust": f[8],
                "caps": f[11], "token": f[14], "curve": f[16], "line": no,
                "fpr": "", "keygrip": "", "sigs": [],
            }
            if rec in ("pub", "sec", "crt", "crs"):
                k["subkeys"] = []
                k["uids"] = []
                k["secret"] = rec in ("sec", "crs")
                keys.append(k)
                cur = k
            elif cur is not None:
                k["secret"] = rec == "ssb"
                cur["subkeys"].append(k)
            else:
                continue
            last_key = k
        elif rec == "fpr" and last_key is not None:
            last_key["fpr"] = f[9].upper()
        elif rec == "grp" and last_key is not None:
            last_key["keygrip"] = f[9].upper()
        elif rec in ("uid", "uat") and cur is not None:
            cur["uids"].append({"validity": f[1], "created": _ts(f[5]),
                                "uid": _unescape_colon(f[9]), "line": no})
        elif rec in ("sig", "rev") and cur is not None:
            sig = {"rec": rec, "algo": int(f[3]) if f[3].isdigit() else 0,
                   "keyid": f[4].upper(), "created": _ts(f[5]),
                   "class": f[10], "hash": int(f[15]) if f[15].isdigit() else 0,
                   "uid": _unescape_colon(f[9]), "line": no}
            target = last_key if last_key is not None else cur
            target["sigs"].append(sig)
            if rec == "rev":
                target["validity"] = "r"
    return keys

def _is_expired(k: Dict[str, Any], now: int) -> bool:
    return k.get("validity") == "e" or bool(k.get("expires") and k["expires"] <= now)

def _key_label(k: Dict[str, Any]) -> str:
    uid = k["uids"][0]["uid"] if k.get("uids") else ""
    kid = k.get("keyid") or (k.get("fpr") or "")[-16:]
    return f"{kid} {uid}".strip()

def _key_strength(k: Dict[str, Any]) -> Tuple[str, str]:
    """Return (rating, note) for a key record."""
    a, b, curve = k.get("algo", 0), k.get("bits", 0), (k.get("curve") or "").lower()
    if a in (1, 2, 3):
        if b and b < 2048:
            return "weak", f"RSA {b}"
        if b and b < 3072:
            return "fair", f"RSA {b}"
        return "strong", f"RSA {b}"
    if a == 17:
        return ("weak" if b < 2048 else "fair"), f"DSA {b}"
    if a in (16, 20):
        return ("weak" if b < 2048 else "fair"), f"Elgamal {b}"
    if a in (18, 19, 22, 25, 26, 27, 28):
        if curve and curve not in GOOD_CURVES:
            return "fair", f"{algo_name(a)} {curve}"
        return "strong", f"{algo_name(a)} {curve or ''}".strip()
    return "unknown", algo_name(a)

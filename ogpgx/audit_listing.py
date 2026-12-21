from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional, Tuple

from .algos import GOOD_CURVES, HASH_ALGOS
from .config import CONFIG
from .finding import finding
from .parse_listing import _VALIDITY, _is_expired, _key_label, _key_strength, algo_name, fmt_ts, parse_colon_listing

def audit_listing(text: str, target: str = "listing", now: Optional[int] = None,
                  protected_grips: Optional[Dict[str, bool]] = None) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Audit a colon listing. Returns (findings, key inventory rows)."""
    now = int(now or time.time())
    fs: List[Dict[str, Any]] = []
    inv: List[Dict[str, Any]] = []
    try:
        keys = parse_colon_listing(text)
    except Exception as e:
        return [finding("GPG-K009", f"listing parse error: {e}", target=target)], []
    min_bits = int(CONFIG.get("min_rsa_bits", 2048))
    rec_bits = int(CONFIG.get("rec_rsa_bits", 3072))
    warn_days = int(CONFIG.get("expiry_warn_days", 30))
    for k in keys:
        lbl = _key_label(k)
        ln = k.get("line", 0)
        a, b = k.get("algo", 0), k.get("bits", 0)
        rating, note = _key_strength(k)
        expired = _is_expired(k, now)
        revoked = k.get("validity") == "r"
        trust = (k.get("ownertrust") or "").lower()
        inv.append({
            "keyid": k.get("keyid", ""), "fpr": k.get("fpr", ""),
            "uid": k["uids"][0]["uid"] if k.get("uids") else "",
            "algo": algo_name(a, k.get("curve", "")), "bits": b,
            "created": fmt_ts(k.get("created")), "expires": fmt_ts(k.get("expires")),
            "validity": _VALIDITY.get(k.get("validity", ""), k.get("validity", "")),
            "ownertrust": _VALIDITY.get(trust, trust), "secret": bool(k.get("secret")),
            "subkeys": len(k.get("subkeys", [])), "strength": rating,
            "status": "revoked" if revoked else ("expired" if expired else "valid"),
        })
        # Weak primary
        if a in (1, 2, 3, 16, 17, 20) and b and b < min_bits:
            fs.append(finding("GPG-L001", f"{note} primary key.", lbl, target, ln))
        elif a in (1, 2, 3) and b and b < rec_bits:
            fs.append(finding("GPG-L012", f"{note} — below {rec_bits} bits.", lbl, target, ln))
        if a in (16, 17, 20) and not (b and b < min_bits):
            fs.append(finding("GPG-L003", f"{note} primary key.", lbl, target, ln))
        if a in (18, 19, 22) and k.get("curve") and k["curve"].lower() not in GOOD_CURVES:
            fs.append(finding("GPG-L014", f"Curve {k['curve']}.", lbl, target, ln))
        # v3 key: 32-hex fingerprint
        fpr = k.get("fpr", "")
        if fpr and len(fpr) == 32:
            fs.append(finding("GPG-L010", "Fingerprint length 128-bit (MD5) indicates v3.",
                              lbl + " fpr " + fpr, target, ln))
        # Trust problems
        if expired and trust in ("f", "u", "m"):
            fs.append(finding("GPG-L004", f"Key expired {fmt_ts(k.get('expires'))} but "
                              f"ownertrust is '{_VALIDITY.get(trust, trust)}'.", lbl, target, ln))
        if revoked and trust in ("f", "u", "m"):
            fs.append(finding("GPG-L005", f"Revoked key still has ownertrust "
                              f"'{_VALIDITY.get(trust, trust)}'.", lbl, target, ln))
        has_secret_recs = any(x.get("secret") for x in keys)
        if trust == "u" and not k.get("secret") and has_secret_recs:
            if not any(x.get("secret") and x.get("keyid") == k.get("keyid") for x in keys):
                fs.append(finding("GPG-L008", "Ultimate trust assigned to a public-only key.",
                                  lbl, target, ln))
        # Signing with expired primary
        caps = k.get("caps", "")
        if expired and k.get("secret") and ("s" in caps or "S" in caps) and not revoked:
            fs.append(finding("GPG-L006", "Expired primary still advertises sign capability.",
                              lbl + " caps=" + caps, target, ln))
        if not k.get("expires") and not revoked:
            fs.append(finding("GPG-L007", "Primary key never expires.", lbl, target, ln))
        elif k.get("expires") and not expired and k["expires"] - now < warn_days * 86400:
            days = (k["expires"] - now) // 86400
            fs.append(finding("GPG-L009", f"Expires in {days} day(s) on {fmt_ts(k['expires'])}.",
                              lbl, target, ln))
        if k.get("created") and k["created"] > now + 86400:
            fs.append(finding("GPG-L015", f"Created {fmt_ts(k['created'])}.", lbl, target, ln))
        # Subkeys
        for sk in k.get("subkeys", []):
            sa, sb = sk.get("algo", 0), sk.get("bits", 0)
            scaps = sk.get("caps", "")
            sexp = _is_expired(sk, now) or sk.get("validity") == "r"
            if sexp:
                continue
            slbl = lbl + " sub " + sk.get("keyid", "")
            if sa == 17:
                fs.append(finding("GPG-L002", f"DSA {sb} subkey.", slbl, target, sk.get("line", 0)))
            elif sa in (1, 2, 3) and sb and sb < min_bits:
                kind = "encryption" if "e" in scaps.lower() else "signing"
                fs.append(finding("GPG-L002", f"RSA {sb} {kind} subkey.", slbl, target,
                                  sk.get("line", 0)))
            elif sa in (16, 20) and sb and sb < min_bits:
                fs.append(finding("GPG-L002", f"Elgamal {sb} encryption subkey.", slbl, target,
                                  sk.get("line", 0)))
        # Weak self-signatures
        for sg in k.get("sigs", []) + [s for sk in k.get("subkeys", []) for s in sk.get("sigs", [])]:
            if sg.get("hash") in (1, 2, 3) and sg.get("keyid") == k.get("keyid"):
                fs.append(finding("GPG-L011", f"Self-signature digest "
                                  f"{HASH_ALGOS.get(sg['hash'], sg['hash'])}.",
                                  lbl, target, sg.get("line", 0)))
                break
        # Secret key on disk / protection hints
        if k.get("secret"):
            tok = (k.get("token") or "").strip()
            grip = k.get("keygrip", "")
            if tok == "#":
                pass   # stub: no secret material
            elif tok and tok not in ("+",):
                pass   # on smartcard (serial number)
            else:
                prot = None if protected_grips is None else protected_grips.get(grip)
                if prot is False:
                    fs.append(finding("GPG-L016", "Matching private-keys-v1.d entry is "
                                      "NOT passphrase-protected.", lbl + " grip " + grip,
                                      target, ln, "critical"))
                elif prot is None and re.search(r"(unprotected|no passphrase|"
                                                r"protection:\s*none)", text, re.I):
                    fs.append(finding("GPG-L016", "Listing annotation indicates missing "
                                      "passphrase protection.", lbl, target, ln))
                else:
                    fs.append(finding("GPG-L013", "Secret primary key material on disk.",
                                      lbl, target, ln))
    return fs, inv

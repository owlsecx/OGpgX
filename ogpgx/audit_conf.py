from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional

from .algos import is_weak_cipher, is_weak_hash
from .config import CONFIG
from .finding import finding
from .parse_conf import ConfView, _hours, _tokens, parse_conf

_MODERN_KEYALGO = re.compile(
    r"(ed25519|ed448|cv25519|cv448|nistp(256|384|521)|brainpoolp(256|384|512)r1|"
    r"rsa(3072|4096|8192)|future-default)", re.I)

def audit_gpg_conf(text: str, target: str = "gpg.conf") -> List[Dict[str, Any]]:
    """Run the gpg.conf ruleset; returns findings (never raises)."""
    fs: List[Dict[str, Any]] = []
    try:
        cv = ConfView(parse_conf(text), target)
    except Exception as e:  # pragma: no cover — defensive
        return [finding("GPG-K009", f"conf parse error: {e}", target=target)]

    def add(rid: str, detail: str, key: str = "", evidence: str = "",
            sev: Optional[str] = None, line: int = 0) -> None:
        ln = line or (cv.line(key) if key else 0)
        ev = evidence or ((key + " " + cv.get(key)).strip() if key else "")
        fs.append(finding(rid, detail, ev, target, ln, sev))

    if cv.has("allow-weak-digest-algos"):
        add("GPG-C001", "SHA1/MD5-based signatures will be accepted as valid.",
            "allow-weak-digest-algos")
    if cv.has("ignore-mdc-error"):
        add("GPG-C002", "Decryption continues even when the modification "
                        "detection code fails — enables EFAIL-style tampering.",
            "ignore-mdc-error")
    if cv.has("disable-mdc") or cv.has("no-force-mdc"):
        k = "disable-mdc" if cv.has("disable-mdc") else "no-force-mdc"
        add("GPG-C020", "Encrypted output may omit integrity protection.", k)

    for key, rid, checker, what in (
        ("personal-digest-preferences", "GPG-C003", is_weak_hash, "hash"),
        ("personal-cipher-preferences", "GPG-C004", is_weak_cipher, "cipher"),
    ):
        if cv.has(key):
            toks = _tokens(cv.get(key))
            bad = [t for t in toks if checker(t)]
            if bad:
                first = bool(toks) and checker(toks[0])
                sev = "high" if first else None
                add(rid, f"Weak {what}(s) {', '.join(bad)} listed"
                         + (" — and preferred FIRST" if first else "") + ".",
                    key, sev=sev)

    if cv.has("default-preference-list"):
        toks = _tokens(cv.get("default-preference-list"))
        bad = [t for t in toks if is_weak_hash(t) or is_weak_cipher(t)]
        if bad:
            add("GPG-C005", f"New keys will advertise weak algorithms: {', '.join(bad)}.",
                "default-preference-list")

    for key, rid, checker in (("cert-digest-algo", "GPG-C006", is_weak_hash),
                              ("s2k-digest-algo", "GPG-C007", is_weak_hash),
                              ("s2k-cipher-algo", "GPG-C008", is_weak_cipher)):
        if cv.has(key) and checker(cv.get(key)):
            add(rid, f"{key} is set to {cv.get(key)}.", key)

    for key in ("cipher-algo", "digest-algo"):
        if cv.has(key):
            v = cv.get(key)
            if is_weak_cipher(v) or is_weak_hash(v):
                add("GPG-C025", f"'{key} {v}' forces a weak algorithm for every operation.", key)

    if cv.has("s2k-count"):
        n = cv.int_of("s2k-count")
        if n is not None and n < 65011712:
            sev = "medium" if n < 1000000 else None
            add("GPG-C009", f"s2k-count {n:,} (< 65,011,712).", "s2k-count", sev=sev)
    if cv.has("s2k-mode"):
        n = cv.int_of("s2k-mode")
        if n in (0, 1):
            add("GPG-C010", f"s2k-mode {n} offers no key-stretching.", "s2k-mode")

    # Key generation policy
    if not cv.has("default-new-key-algo"):
        add("GPG-C011", "No 'default-new-key-algo' — key generation relies on "
                        "build defaults which may be rsa2048/rsa3072.", sev="low")
    else:
        v = cv.get("default-new-key-algo")
        weak = re.search(r"(rsa(512|768|1024|2048)\b|dsa|elg)", v, re.I)
        if weak or not _MODERN_KEYALGO.search(v):
            add("GPG-C011", f"default-new-key-algo '{v}' is not a modern algorithm.",
                "default-new-key-algo")

    # Keyserver privacy
    for no, v in cv.all("keyserver-options"):
        toks = [t.lower() for t in _tokens(v)]
        if "auto-key-retrieve" in toks:
            add("GPG-C012", "Keys are fetched automatically when verifying signatures — "
                            "the keyserver learns who you read mail/files from.",
                evidence="keyserver-options " + v, line=no)
        if "honor-keyserver-url" in toks:
            add("GPG-C026", "A key can redirect refreshes to an attacker-chosen server.",
                evidence="keyserver-options " + v, line=no)
    if cv.has("auto-key-retrieve"):
        add("GPG-C012", "Standalone auto-key-retrieve option is enabled.", "auto-key-retrieve")
    if cv.has("auto-key-locate"):
        v = cv.get("auto-key-locate").lower()
        if any(t in v for t in ("keyserver", "ldap", "dane", "cert", "pka")):
            add("GPG-C013", f"auto-key-locate '{v}' contacts remote services.", "auto-key-locate")
    for no, v in cv.all("keyserver"):
        if re.match(r"^(hkp|http|ldap)://", v.strip(), re.I):
            add("GPG-C014", f"Keyserver {v} is reached without TLS.",
                evidence="keyserver " + v, line=no)
        if "sks-keyservers" in v.lower():
            fs.append(finding("GPG-D002", "The SKS pool is defunct and was hit by "
                              "certificate-flooding attacks.", "keyserver " + v, target, no))

    # Disclosure
    if cv.has("emit-version"):
        add("GPG-C015", "Armored output will carry a 'Version:' header.", "emit-version")

    # Trust & validation
    if cv.has("no-require-cross-certification"):
        add("GPG-C016", "Signing subkeys need no back-signature — a stolen subkey "
                        "can be attached to another identity.", "no-require-cross-certification")
    if cv.has("trust-model"):
        tm = cv.get("trust-model").lower()
        if tm in ("always", "direct"):
            add("GPG-C017", f"trust-model {tm}: every key is treated as valid.", "trust-model",
                sev="high" if tm == "always" else "medium")
    if cv.has("always-trust"):
        add("GPG-C017", "always-trust skips key validation.", "always-trust")
    if cv.has("allow-old-cipher-algos"):
        add("GPG-C018", "64-bit block ciphers (3DES/CAST5/Blowfish/IDEA) re-enabled.",
            "allow-old-cipher-algos")
    if cv.has("allow-weak-key-signatures"):
        add("GPG-C022", "SHA1 key-binding signatures accepted.", "allow-weak-key-signatures")
    for k in ("ignore-time-conflict", "ignore-valid-from", "ignore-crc-error",
              "allow-non-selfsigned-uid", "allow-freeform-uid"):
        if cv.has(k):
            add("GPG-C023", f"'{k}' relaxes OpenPGP validation.", k,
                sev="low" if k == "allow-freeform-uid" else None)
    for k in ("rfc2440", "rfc4880-compat", "pgp6", "pgp7", "pgp8", "rfc1991", "openpgp"):
        if cv.has(k):
            add("GPG-C021", f"Compatibility mode '{k}' changes algorithm defaults.", k,
                sev="low" if k in ("pgp8", "openpgp") else None)
    if cv.has("compliance"):
        v = cv.get("compliance").lower()
        if v in ("pgp6", "pgp7", "rfc2440"):
            add("GPG-C021", f"compliance {v} selects legacy algorithms.", "compliance")

    kf = cv.get("keyid-format").lower() if cv.has("keyid-format") else ""
    if kf in ("short", "0xshort"):
        add("GPG-C019", "32-bit key IDs are trivially collidable (Evil32).", "keyid-format")
    if not cv.has("with-fingerprint") and not cv.has("with-subkey-fingerprint") \
            and len(cv) > 0:
        add("GPG-C027", "Add 'with-fingerprint' so identities are verified by full fingerprint.")

    for k in ("default-key", "encrypt-to", "hidden-encrypt-to", "default-recipient", "trusted-key"):
        for no, v in cv.all(k):
            vv = v.strip().replace(" ", "")
            if vv.lower().startswith("0x"):
                vv = vv[2:]
            if re.fullmatch(r"[0-9A-Fa-f]{8}", vv):
                fs.append(finding("GPG-C028", f"'{k}' uses a 32-bit key ID.",
                                  k + " " + v, target, no))
            elif re.fullmatch(r"[0-9A-Fa-f]{16}", vv):
                fs.append(finding("GPG-C028", f"'{k}' uses a 64-bit key ID — prefer full fingerprint.",
                                  k + " " + v, target, no, "low"))

    for k in ("passphrase", "passphrase-file", "passphrase-fd"):
        if cv.has(k):
            sev = None if k != "passphrase-fd" else "low"
            shown = cv.get(k) if (k != "passphrase" or CONFIG.get("show_pass")) else "********"
            add("GPG-C024", f"'{k}' supplies secret material non-interactively.",
                evidence=k + " " + shown, sev=sev, line=cv.line(k))
    if cv.get("pinentry-mode").lower() == "loopback":
        add("GPG-C029", "Passphrases are read via the calling process, bypassing pinentry.",
            "pinentry-mode")

    hardening = {"personal-digest-preferences", "personal-cipher-preferences",
                 "cert-digest-algo", "no-emit-version", "keyid-format",
                 "default-preference-list", "with-fingerprint", "s2k-digest-algo"}
    if len(cv) == 0 or not (set(cv.last) & hardening):
        add("GPG-C030", "None of the common hardening options are present "
                        "(digest/cipher preferences, keyid-format, no-emit-version ...).")
    return fs

# ═══════════════════════════════════════════════════════════════
# AUDIT — gpg-agent.conf
# ═══════════════════════════════════════════════════════════════

def audit_agent_conf(text: str, target: str = "gpg-agent.conf") -> List[Dict[str, Any]]:
    fs: List[Dict[str, Any]] = []
    cv = ConfView(parse_conf(text), target)
    max_ttl = int(CONFIG.get("max_cache_ttl", 7200))
    def_ttl = int(CONFIG.get("default_cache_ttl", 900))

    def add(rid: str, detail: str, key: str = "", sev: Optional[str] = None) -> None:
        ev = (key + " " + cv.get(key)).strip() if key else ""
        fs.append(finding(rid, detail, ev, target, cv.line(key) if key else 0, sev))

    d = cv.int_of("default-cache-ttl")
    if d is not None and d > def_ttl:
        add("GPG-A001", f"Passphrases stay cached {_hours(d)} after last use "
                        f"(policy ≤ {_hours(def_ttl)}).", "default-cache-ttl",
            sev="high" if d >= 86400 else None)
    m = cv.int_of("max-cache-ttl")
    if m is not None and m > max_ttl:
        add("GPG-A002", f"Cached passphrases live up to {_hours(m)} "
                        f"(policy ≤ {_hours(max_ttl)}).", "max-cache-ttl",
            sev="medium" if m < 86400 else None)
    for k, lim in (("default-cache-ttl-ssh", def_ttl), ("max-cache-ttl-ssh", max_ttl)):
        v = cv.int_of(k)
        if v is not None and v > lim:
            add("GPG-A003", f"{k} = {_hours(v)} (policy ≤ {_hours(lim)}).", k)
    if cv.has("allow-loopback-pinentry"):
        add("GPG-A004", "Callers may feed passphrases directly, bypassing pinentry.",
            "allow-loopback-pinentry")
    if cv.has("allow-preset-passphrase"):
        add("GPG-A005", "gpg-preset-passphrase may load passphrases into the cache "
                        "without user interaction.", "allow-preset-passphrase")
    if cv.has("enable-ssh-support"):
        add("GPG-A006", "gpg-agent acts as ssh-agent.", "enable-ssh-support")
    if cv.has("no-grab"):
        add("GPG-A007", "Pinentry will not grab the keyboard — passphrase may leak "
                        "to other X11 clients.", "no-grab")
    if cv.has("allow-emacs-pinentry"):
        add("GPG-A011", "Emacs may answer pinentry prompts.", "allow-emacs-pinentry")
    if cv.has("s2k-count"):
        n = cv.int_of("s2k-count")
        if n is not None and n < 1000000:
            add("GPG-A012", f"Agent s2k-count {n:,} weakens on-disk key protection.", "s2k-count")
    pp = cv.get("pinentry-program")
    if pp:
        bad = re.match(r"^(/tmp/|/var/tmp/|/dev/shm/|\./|~/|/home/)", pp)
        try:
            pst = os.stat(pp)
            if pst.st_mode & 0o022:
                bad = True  # type: ignore[assignment]
        except OSError:
            pass
        if bad:
            add("GPG-A009", f"pinentry-program '{pp}' is in a user-writable location — "
                            "a trojan pinentry captures every passphrase.", "pinentry-program")
    minlen = cv.int_of("min-passphrase-len")
    if not cv.has("enforce-passphrase-constraints") or (minlen is not None and minlen < 12):
        why = []
        if not cv.has("enforce-passphrase-constraints"):
            why.append("constraints not enforced")
        if minlen is not None and minlen < 12:
            why.append(f"min-passphrase-len {minlen}")
        add("GPG-A008", "Passphrase policy: " + ", ".join(why) + ".",
            "min-passphrase-len" if minlen is not None else "",
            sev="medium" if (minlen is not None and minlen < 8) else "low")
    if len(cv) > 0 and not cv.has("ignore-cache-for-signing"):
        add("GPG-A010", "Cached passphrases are reused for signing.")
    return fs

# ═══════════════════════════════════════════════════════════════
# AUDIT — dirmngr.conf
# ═══════════════════════════════════════════════════════════════

def audit_dirmngr_conf(text: str, target: str = "dirmngr.conf") -> List[Dict[str, Any]]:
    fs: List[Dict[str, Any]] = []
    cv = ConfView(parse_conf(text), target)
    for no, v in cv.all("keyserver"):
        vv = v.strip()
        if re.match(r"^(hkp|http|ldap)://", vv, re.I):
            fs.append(finding("GPG-D001", f"Keyserver {vv} without TLS — lookups can "
                              "be observed and spoofed.", "keyserver " + vv, target, no))
        if "sks-keyservers" in vv.lower():
            fs.append(finding("GPG-D002", "SKS pool is offline and was poisoned in 2019.",
                              "keyserver " + vv, target, no))
    if cv.has("allow-version-check"):
        fs.append(finding("GPG-D003", "dirmngr contacts versions.gnupg.org periodically.",
                          "allow-version-check", target, cv.line("allow-version-check")))
    for no, v in cv.all("ldapserver"):
        if not re.search(r"(ldaps://|starttls|ldaptls)", v, re.I):
            fs.append(finding("GPG-D004", "LDAP keyserver without TLS.",
                              "ldapserver " + v, target, no))
    for k in ("ignore-ocsp-service-url", "ignore-http-dp", "ignore-ldap-dp", "disable-http"):
        if cv.has(k) and k.startswith("ignore"):
            fs.append(finding("GPG-D006", f"'{k}' weakens certificate revocation checks.",
                              k, target, cv.line(k)))
    if len(cv) > 0 and not cv.has("use-tor"):
        fs.append(finding("GPG-D005", "Keyserver queries reveal the client IP.", "", target))
    return fs

def audit_conf_any(text: str, kind: str, target: str) -> List[Dict[str, Any]]:
    try:
        if kind == "agent":
            return audit_agent_conf(text, target)
        if kind == "dirmngr":
            return audit_dirmngr_conf(text, target)
        return audit_gpg_conf(text, target)
    except Exception as e:
        return [finding("GPG-K009", f"internal error while auditing {target}: {e}",
                        target=target, severity="info")]

from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import Any, Dict, List

from .finding import finding
from .parse_conf import read_text_safe

def _mode_str(m: int) -> str:
    return stat.filemode(m) + f" ({oct(m & 0o777)})"

def classify_private_key_file(path: Path) -> str:
    """Return 'protected', 'unprotected', 'shadowed' or 'unknown'.

    Reads only the first 512 bytes to identify the S-expression type
    (extended 'Key:' format or canonical '(11:private-key' form). The key
    material itself is never parsed or decrypted.
    """
    try:
        with open(path, "rb") as f:
            head = f.read(512)
    except OSError:
        return "unknown"
    h = head.decode("latin-1", errors="replace")
    if "protected-private-key" in h:
        return "protected"
    if "shadowed-private-key" in h:
        return "shadowed"
    if re.search(r"(\(\d+:private-key|Key:\s*\(private-key|^\(private-key)", h, re.M):
        return "unprotected"
    return "unknown"

_SENSITIVE_CONF = ("gpg.conf", "gpg-agent.conf", "dirmngr.conf", "trustdb.gpg",
                   "sshcontrol", "common.conf", "scdaemon.conf", "gpgsm.conf",
                   "pubring.kbx", "pubring.gpg", "tofu.db")

def scan_homedir(home: Path) -> Dict[str, Any]:
    """Scan a GnuPG homedir. Returns {findings, confs, listing_grips, files}."""
    fs: List[Dict[str, Any]] = []
    res: Dict[str, Any] = {"findings": fs, "confs": {}, "grips": {}, "files": 0,
                           "homedir": str(home)}
    tgt = str(home)
    try:
        hst = home.stat()
    except OSError as e:
        fs.append(finding("GPG-K009", f"cannot stat homedir: {e}", target=tgt, severity="info"))
        return res
    if not home.is_dir():
        fs.append(finding("GPG-K009", "homedir is not a directory", target=tgt, severity="info"))
        return res
    owner = hst.st_uid
    if hst.st_mode & 0o077:
        fs.append(finding("GPG-H001", f"Mode {_mode_str(hst.st_mode)}.", tgt, tgt,
                          severity="critical" if hst.st_mode & 0o007 else None))
    # Config files
    for name in ("gpg.conf", "gpg-agent.conf", "dirmngr.conf"):
        p = home / name
        if p.is_file():
            txt = read_text_safe(p)
            if txt is not None:
                res["confs"][name] = txt
    # Walk tree (bounded)
    count = 0
    pk_dir = home / "private-keys-v1.d"
    for root, dirs, files in os.walk(home, followlinks=False):
        rp = Path(root)
        depth = len(rp.relative_to(home).parts)
        if depth > 4:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if not d.startswith("S.")]
        for name in list(files) + [d for d in dirs]:
            count += 1
            if count > 20000:
                break
            p = rp / name
            rel = str(p.relative_to(home))
            try:
                lst = p.lstat()
            except OSError:
                continue
            if stat.S_ISLNK(lst.st_mode):
                try:
                    real = p.resolve()
                    if home.resolve() not in real.parents and real != home.resolve():
                        fs.append(finding("GPG-H012", f"{rel} → {real}", rel, tgt))
                except OSError:
                    pass
                continue
            if stat.S_ISSOCK(lst.st_mode):
                continue
            if lst.st_uid != owner:
                fs.append(finding("GPG-H009", f"{rel} owned by uid {lst.st_uid}, homedir by {owner}.",
                                  rel, tgt))
            base = name.lower()
            if p.is_dir() and p == pk_dir:
                if lst.st_mode & 0o077:
                    fs.append(finding("GPG-H002", f"Mode {_mode_str(lst.st_mode)}.", rel, tgt))
            elif rp == pk_dir and base.endswith(".key"):
                if lst.st_mode & 0o077:
                    fs.append(finding("GPG-H003", f"{rel} mode {_mode_str(lst.st_mode)}.", rel, tgt))
                kind = classify_private_key_file(p)
                grip = name[:-4].upper()
                res["grips"][grip] = (kind != "unprotected")
                if kind == "unprotected":
                    fs.append(finding("GPG-H004", f"{rel} contains a plain (private-key …) "
                                      "S-expression.", rel, tgt))
                elif kind == "shadowed":
                    fs.append(finding("GPG-H013", f"{rel} is a stub referencing a token.", rel, tgt))
            elif base == "secring.gpg":
                try:
                    size = lst.st_size
                except OSError:
                    size = 0
                if size > 0:
                    fs.append(finding("GPG-H005", f"secring.gpg ({size:,} bytes) still present.",
                                      rel, tgt))
                if lst.st_mode & 0o077:
                    fs.append(finding("GPG-H006", f"Mode {_mode_str(lst.st_mode)}.", rel, tgt))
            elif base in _SENSITIVE_CONF:
                if lst.st_mode & 0o022:
                    fs.append(finding("GPG-H007", f"{rel} mode {_mode_str(lst.st_mode)}.", rel, tgt))
                if base == "pubring.gpg" and lst.st_size > 0 and not (home / "pubring.kbx").exists():
                    fs.append(finding("GPG-H008", "Keyring is still in legacy pubring.gpg format.",
                                      rel, tgt))
                if base == "sshcontrol":
                    txt = read_text_safe(p) or ""
                    grips = [l for l in txt.splitlines() if re.match(r"^\s*[0-9A-Fa-f]{40}", l)]
                    if grips:
                        fs.append(finding("GPG-H014", f"{len(grips)} keygrip(s) exported to SSH.",
                                          rel, tgt))
            elif rp.name == "openpgp-revocs.d" and base.endswith(".rev"):
                if lst.st_mode & 0o077:
                    fs.append(finding("GPG-H011", f"{rel} mode {_mode_str(lst.st_mode)}.", rel, tgt))
    res["files"] = count
    rev = home / "openpgp-revocs.d"
    has_rev = rev.is_dir() and any(x.suffix == ".rev" for x in rev.iterdir()) if rev.is_dir() else False
    if (pk_dir.is_dir() and any(pk_dir.glob("*.key"))) and not has_rev:
        fs.append(finding("GPG-H010", "openpgp-revocs.d has no .rev files.", "", tgt))
    return res

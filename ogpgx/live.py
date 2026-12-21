from __future__ import annotations

import shutil
import subprocess
from typing import Dict, List, Optional, Tuple

from .config import CONFIG

def gpg_available() -> Optional[str]:
    return shutil.which(str(CONFIG.get("gpg_binary", "gpg"))) or shutil.which("gpg2")

def live_listing(homedir: Optional[str] = None) -> Tuple[str, str]:
    """Run read-only listing commands. Returns (listing_text, error)."""
    gpg = gpg_available()
    if not gpg:
        return "", "gpg binary not found in PATH"
    base = [gpg, "--batch", "--no-tty", "--with-colons", "--fixed-list-mode",
            "--with-fingerprint", "--with-keygrip", "--no-auto-check-trustdb"]
    if homedir:
        base += ["--homedir", homedir]
    out_parts: List[str] = []
    errs: List[str] = []
    for op in (["--list-keys"], ["--list-secret-keys"]):
        try:
            r = subprocess.run(base + op, capture_output=True, timeout=float(CONFIG.get("live_timeout", 20)),
                               stdin=subprocess.DEVNULL, check=False)
            out_parts.append(r.stdout.decode("utf-8", errors="replace"))
            if r.returncode not in (0, 2):
                errs.append(f"{' '.join(op)} rc={r.returncode}")
        except subprocess.TimeoutExpired:
            errs.append(f"{' '.join(op)} timed out")
        except OSError as e:
            errs.append(str(e))
    return merge_listings(out_parts), "; ".join(errs)

def merge_listings(parts: List[str]) -> str:
    """Merge a --list-keys and --list-secret-keys output; secret records take
    precedence and ownertrust is copied from the public record."""
    pub = parts[0] if parts else ""
    sec = parts[1] if len(parts) > 1 else ""
    sec_ids = set()
    for ln in sec.splitlines():
        f = ln.split(":")
        if f and f[0] == "sec" and len(f) > 4:
            sec_ids.add(f[4])
    out: List[str] = []
    skip = False
    for ln in pub.splitlines():
        f = ln.split(":")
        if f and f[0] == "pub":
            skip = len(f) > 4 and f[4] in sec_ids
        if not skip:
            out.append(ln)
    trust: Dict[str, str] = {}
    for ln in pub.splitlines():
        f = ln.split(":")
        if f and f[0] == "pub" and len(f) > 8:
            trust[f[4]] = f[8]
    for ln in sec.splitlines():
        f = ln.split(":")
        if f and f[0] == "sec" and len(f) > 8 and not f[8] and f[4] in trust:
            f[8] = trust[f[4]]
            ln = ":".join(f)
        out.append(ln)
    return "\n".join(out) + "\n"

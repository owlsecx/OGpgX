from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

def read_text_safe(path: Path, limit: int = 4 * 1024 * 1024) -> Optional[str]:
    """Read a text file tolerantly; returns None on failure."""
    try:
        with open(path, "rb") as f:
            data = f.read(limit)
        return data.decode("utf-8", errors="replace")
    except (OSError, ValueError):
        return None

def parse_conf(text: str) -> List[Tuple[int, str, str]]:
    """Parse a GnuPG-style option file into (lineno, option, value) tuples.

    Rules follow gpgconf conventions: '#' starts a comment at line start,
    options are 'name [value]', an optional leading '--' is accepted,
    surrounding quotes on the value are stripped. Invalid lines are skipped.
    """
    out: List[Tuple[int, str, str]] = []
    if not text:
        return out
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.replace("\t", " ").strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            continue           # gpgconf.conf style groups — ignore
        if line.startswith("--"):
            line = line[2:]
        parts = line.split(None, 1)
        if not parts:
            continue
        key = parts[0].strip().lower()
        if not re.match(r"^[a-z0-9][a-z0-9_\-]*$", key):
            continue
        val = parts[1].strip() if len(parts) > 1 else ""
        if "#" in val and not val.startswith('"'):
            val = val.split(" #", 1)[0].strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        out.append((no, key, val))
    return out

class ConfView:
    """Convenience lookup over parsed conf entries (last value wins)."""

    def __init__(self, entries: List[Tuple[int, str, str]], name: str = "") -> None:
        self.entries = entries
        self.name = name
        self.last: Dict[str, Tuple[int, str]] = {}
        for no, k, v in entries:
            self.last[k] = (no, v)

    def has(self, key: str) -> bool:
        return key in self.last

    def get(self, key: str, default: str = "") -> str:
        return self.last.get(key, (0, default))[1]

    def line(self, key: str) -> int:
        return self.last.get(key, (0, ""))[0]

    def all(self, key: str) -> List[Tuple[int, str]]:
        return [(no, v) for no, k, v in self.entries if k == key]

    def int_of(self, key: str) -> Optional[int]:
        v = self.get(key, "")
        m = re.match(r"^\s*(\d+)", v)
        return int(m.group(1)) if m else None

    def __len__(self) -> int:
        return len(self.entries)

def detect_conf_kind(path: str, text: str = "") -> str:
    """Guess whether a file is gpg.conf, gpg-agent.conf or dirmngr.conf."""
    n = Path(path).name.lower()
    if "agent" in n:
        return "agent"
    if "dirmngr" in n:
        return "dirmngr"
    if n.startswith("gpg") or n.endswith(".conf"):
        pass
    keys = {k for _, k, _ in parse_conf(text or "")}
    agent_keys = {"default-cache-ttl", "max-cache-ttl", "pinentry-program",
                  "enable-ssh-support", "allow-loopback-pinentry", "allow-preset-passphrase"}
    dir_keys = {"use-tor", "allow-version-check", "hkp-cacert", "ldapserver",
                "honor-http-proxy", "standard-resolver"}
    if keys & agent_keys and not keys & {"personal-digest-preferences", "default-key"}:
        return "agent"
    if keys & dir_keys and "keyserver-options" not in keys:
        return "dirmngr"
    return "gpgconf"

def _tokens(val: str) -> List[str]:
    return [t for t in re.split(r"[\s,]+", val) if t]

def _hours(secs: int) -> str:
    if secs >= 86400:
        return f"{secs/86400:.1f} days"
    if secs >= 3600:
        return f"{secs/3600:.1f} h"
    return f"{secs} s"

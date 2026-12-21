from __future__ import annotations

import base64
import re
from typing import Any, Dict, List, Optional, Tuple

_CRC24_INIT = 0xB704CE
_CRC24_POLY = 0x1864CFB

def crc24(data: bytes) -> int:
    crc = _CRC24_INIT
    for b in data:
        crc ^= b << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= _CRC24_POLY
    return crc & 0xFFFFFF

_ARMOR_RE = re.compile(
    r"-----BEGIN PGP ([A-Z ,0-9/]+)-----\s*?\n(.*?)-----END PGP \1-----", re.S)

def parse_armor(text: str) -> List[Dict[str, Any]]:
    """Extract every armored block: headers, payload bytes, CRC result."""
    blocks: List[Dict[str, Any]] = []
    text = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    for m in _ARMOR_RE.finditer(text):
        kind, body = m.group(1).strip(), m.group(2)
        lines = body.split("\n")
        headers: List[Tuple[str, str]] = []
        i = 0
        # headers until blank line (if any header-like lines exist)
        while i < len(lines) and ":" in lines[i] and not re.fullmatch(r"[A-Za-z0-9+/=]+", lines[i].strip()):
            hk, _, hv = lines[i].partition(":")
            headers.append((hk.strip(), hv.strip()))
            i += 1
        if i < len(lines) and lines[i].strip() == "":
            i += 1
        b64_lines: List[str] = []
        crc_line = ""
        for ln in lines[i:]:
            s = ln.strip()
            if not s:
                continue
            if s.startswith("=") and len(s) == 5:
                crc_line = s[1:]
                continue
            b64_lines.append(s)
        joined = "".join(b64_lines)
        joined = re.sub(r"[^A-Za-z0-9+/=]", "", joined)
        data = b""
        error = ""
        try:
            pad = (-len(joined)) % 4
            data = base64.b64decode(joined + "=" * pad, validate=False)
        except (ValueError, base64.binascii.Error) as e:  # type: ignore[attr-defined]
            error = f"base64 decode failed: {e}"
        crc_ok: Optional[bool] = None
        if crc_line and data:
            try:
                want = int.from_bytes(base64.b64decode(crc_line), "big")
                crc_ok = (want == crc24(data))
            except (ValueError, base64.binascii.Error):  # type: ignore[attr-defined]
                crc_ok = False
        blocks.append({"kind": kind, "headers": headers, "data": data,
                       "crc_present": bool(crc_line), "crc_ok": crc_ok, "error": error})
    return blocks

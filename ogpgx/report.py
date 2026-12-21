from __future__ import annotations

import concurrent.futures as cf
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit_armored import audit_armored
from .audit_conf import audit_conf_any
from .audit_listing import audit_listing
from .colours import C, color, no_color
from .finding import finding
from .homedir import scan_homedir
from .live import live_listing
from .meta import __version__
from .parse_conf import detect_conf_kind, read_text_safe
from .severity import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .ui import stamp

def new_report() -> Dict[str, Any]:
    return {"tool": "OGpgX", "version": __version__, "generated": stamp(),
            "host": os.uname().nodename if hasattr(os, "uname") else "",
            "targets": [], "findings": [], "inventory": [], "packets": [],
            "notes": []}

def add_conf(rep: Dict[str, Any], text: str, kind: str, target: str) -> None:
    rep["targets"].append({"type": kind, "path": target})
    rep["findings"].extend(audit_conf_any(text, kind, target))

def add_listing(rep: Dict[str, Any], text: str, target: str,
                grips: Optional[Dict[str, bool]] = None, now: Optional[int] = None) -> None:
    rep["targets"].append({"type": "listing", "path": target})
    fs, inv = audit_listing(text, target, now=now, protected_grips=grips)
    rep["findings"].extend(fs)
    rep["inventory"].extend(inv)

def add_armored(rep: Dict[str, Any], text: str, target: str, now: Optional[int] = None) -> None:
    rep["targets"].append({"type": "armor", "path": target})
    fs, inv, ov = audit_armored(text, target, now=now)
    rep["findings"].extend(fs)
    rep["inventory"].extend(inv)
    rep["packets"].extend(ov)

def add_homedir(rep: Dict[str, Any], home: Path, live: bool = False,
                now: Optional[int] = None) -> Dict[str, bool]:
    rep["targets"].append({"type": "homedir", "path": str(home)})
    sc = scan_homedir(home)
    rep["findings"].extend(sc["findings"])
    for name, txt in sc["confs"].items():
        kind = detect_conf_kind(name, txt)
        add_conf(rep, txt, kind, str(home / name))
    if "gpg.conf" not in sc["confs"] and home.is_dir():
        rep["findings"].append(finding("GPG-C030", "No gpg.conf in homedir — defaults only.",
                                       target=str(home / "gpg.conf"), severity="low"))
        rep["findings"].append(finding("GPG-C011", "No gpg.conf → no default-new-key-algo.",
                                       target=str(home / "gpg.conf"), severity="low"))
    for cand in ("listing.txt", "keys.colons", "ogpgx-listing.txt"):
        p = home / cand
        if p.is_file():
            add_listing(rep, read_text_safe(p) or "", str(p), sc["grips"], now)
    if live:
        txt, e = live_listing(str(home))
        if e:
            rep["notes"].append("live: " + e)
        if txt.strip():
            add_listing(rep, txt, "live:" + str(home), sc["grips"], now)
    rep["notes"].append(f"homedir {home}: {sc['files']} entries scanned, "
                        f"{len(sc['grips'])} private key file(s)")
    return sc["grips"]

def dedupe(fs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = set()
    out = []
    for f in fs:
        k = (f["rule"], f["target"], f["line"], f["evidence"], f["detail"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def finalize(rep: Dict[str, Any], min_sev: str = "info") -> Dict[str, Any]:
    fs = dedupe(rep["findings"])
    fs = [f for f in fs if sev_at_least(f["severity"], min_sev)]
    fs.sort(key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"], f["target"], f["line"]))
    rep["findings"] = fs
    counts = {s: 0 for s in SEVERITIES}
    for f in fs:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    penalty = sum(_SEV_PENALTY.get(f["severity"], 0) for f in fs)
    score = max(0, 100 - min(100, penalty))
    if counts["critical"]:
        score = min(score, 39)
    elif counts["high"] >= 3:
        score = min(score, 59)
    rep["summary"] = {"counts": counts, "total": len(fs), "score": score,
                      "grade": _grade(score), "keys": len(rep["inventory"])}
    return rep

def _grade(score: int) -> str:
    for g, t in (("A+", 97), ("A", 90), ("B", 80), ("C", 70), ("D", 55), ("E", 40)):
        if score >= t:
            return g
    return "F"

def grade_color(g: str) -> str:
    return {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.CYAN, "C": C.YELLOW,
            "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}.get(g, C.WHITE)

def score_bar(score: float, width: int = 20) -> str:
    filled = int(round(width * max(0.0, min(100.0, score)) / 100))
    clr = C.GREEN if score >= 80 else C.YELLOW if score >= 60 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def run_with_spinner(fn, *args, label: str = "working", **kwargs) -> Any:
    """Run fn in a worker thread showing the template braille spinner."""
    t0 = time.time()
    with cf.ThreadPoolExecutor(max_workers=1) as ex:
        fut = ex.submit(fn, *args, **kwargs)
        frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
        i = 0
        while not fut.done():
            if not no_color():
                sys.stdout.write(f"\r  {color(frames[i % len(frames)], C.CYAN)} "
                                 f"{color(f'{label}… {time.time()-t0:4.1f}s', C.DIM)}")
                sys.stdout.flush()
            i += 1
            time.sleep(0.1)
        if not no_color():
            sys.stdout.write("\r" + " " * 50 + "\r")
        return fut.result()

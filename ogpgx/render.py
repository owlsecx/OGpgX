from __future__ import annotations

from typing import Any, Dict, List

from .algos import HASH_ALGOS
from .colours import C, color
from .parse_listing import algo_name, fmt_ts
from .report import finalize, grade_color, score_bar
from .severity import _SEV_COLOR, sev_label
from .ui import ok, section, table, wrap_print

def render_summary(rep: Dict[str, Any]) -> None:
    s = rep.get("summary") or finalize(rep)["summary"]
    section("Posture summary")
    g = s["grade"]
    print(f"  │ Score  {score_bar(s['score'])}  {color(str(s['score']) + '/100', C.BOLD)}   "
          f"Grade {color(g, grade_color(g))}")
    parts = []
    for sev in ("critical", "high", "medium", "low", "info"):
        n = s["counts"].get(sev, 0)
        parts.append(color(f"{sev[:4].upper()} {n}", _SEV_COLOR[sev] if n else C.DIM))
    print("  │ " + "  ".join(parts))
    print(f"  │ Targets {len(rep['targets'])}   Keys {s['keys']}   Findings {s['total']}")
    for n in rep.get("notes", []):
        print("  │ " + color(n, C.DIM))

def render_targets(rep: Dict[str, Any]) -> None:
    if not rep["targets"]:
        return
    section("Targets audited")
    for t in rep["targets"]:
        typ = str(t["type"]).ljust(8)
        print("  │ " + color(typ, C.CYAN) + " " + str(t["path"]))

def render_inventory(rep: Dict[str, Any]) -> None:
    inv = rep.get("inventory") or []
    if not inv:
        return
    section(f"Key inventory ({len(inv)})")
    rows = []
    for k in inv:
        st = k.get("strength", "")
        stc = {"weak": C.RED, "fair": C.YELLOW, "strong": C.GREEN}.get(st, C.DIM)
        status = k.get("status", "")
        sc = {"valid": C.GREEN, "expired": C.ORANGE, "revoked": C.RED}.get(status, C.DIM)
        rows.append([
            ("sec " if k.get("secret") else "pub ") + (k.get("keyid") or "")[-16:],
            k.get("algo", ""), str(k.get("bits") or ""), color(st, stc),
            k.get("created", ""), k.get("expires", ""), color(status, sc),
            k.get("ownertrust", "") or "-", (k.get("uid") or "")[:34],
        ])
    table(["Key", "Algo", "Bits", "Strength", "Created", "Expires", "Status", "Trust", "UID"],
          rows, max_col=36)

def render_packets(rep: Dict[str, Any]) -> None:
    for blk in rep.get("packets") or []:
        section(f"Armor block #{blk['block']} — PGP {blk['kind']}")
        for hk, hv in blk.get("headers", []):
            print(f"  │ {color(hk + ':', C.DIM)} {hv}")
        crc = blk.get("crc_ok")
        crc_s = color("OK", C.GREEN) if crc else (color("MISMATCH", C.RED) if crc is False
                                                    else color("absent", C.DIM))
        print(f"  │ CRC24: {crc_s}")
        rows = []
        for p in blk.get("packets", [])[:60]:
            extra = ""
            if p["tag"] in (5, 6, 7, 14):
                extra = (f"v{p.get('version')} {algo_name(p.get('algo'))} {p.get('bits') or ''} "
                         f"id {p.get('keyid') or '?'} created {fmt_ts(p.get('created'))}")
            elif p["tag"] == 13:
                extra = str(p.get("uid", ""))[:50]
            elif p["tag"] == 2:
                extra = (f"type 0x{int(p.get('sigtype') or 0):02x} "
                         f"hash {HASH_ALGOS.get(p.get('hash') or 0, p.get('hash'))}")
            rows.append([str(p["offset"]), str(p["tag"]), p["name"], str(p["length"]), extra])
        table(["Off", "Tag", "Packet", "Len", "Details"], rows, max_col=64)

def render_findings(rep: Dict[str, Any], verbose: bool = True) -> None:
    fs = rep.get("findings") or []
    section(f"Findings ({len(fs)})")
    if not fs:
        ok("No findings at the selected severity — configuration looks hardened.")
        return
    for f in fs:
        loc = f["target"] + (f":{f['line']}" if f.get("line") else "")
        print(f"  {sev_label(f['severity'])} {color(f['rule'], C.CYAN)}  {color(f['title'], C.WHITE + C.BOLD)}")
        if verbose:
            if f.get("detail"):
                wrap_print(f["detail"], indent=8, clr=C.WHITE)
            if f.get("evidence"):
                print("        " + color("evidence: ", C.DIM) + color(f["evidence"][:120], C.YELLOW))
            print("        " + color("where:    ", C.DIM) + color(loc, C.DIM))
            print("        " + color("map:      ", C.DIM) + color(f"{f['cwe']}  MITRE {f['mitre']}", C.MAGENTA))
            print("        " + color("fix:      ", C.DIM) + color(f["fix"], C.GREEN))

def render_report(rep: Dict[str, Any], verbose: bool = True) -> None:
    render_targets(rep)
    render_inventory(rep)
    if verbose:
        render_packets(rep)
    render_findings(rep, verbose)
    render_summary(rep)

def top_actions(rep: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    seen, out = set(), []
    for f in rep.get("findings", []):
        if f["severity"] in ("critical", "high", "medium") and f["rule"] not in seen:
            seen.add(f["rule"])
            out.append(f)
        if len(out) >= n:
            break
    return out

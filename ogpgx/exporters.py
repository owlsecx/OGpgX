from __future__ import annotations

import csv
import io
import json
from typing import Any, Dict, List

from .meta import __author__, __version__, __website__
from .render import top_actions
from .rules_catalog import RULES
from .severity import _SARIF_LEVEL
from .ui import stamp

def report_to_txt(rep: Dict[str, Any]) -> str:
    s = rep["summary"]
    L: List[str] = []
    L.append("=" * 72)
    L.append(f"OGpgX {__version__} — GnuPG / OpenPGP audit report")
    L.append(f"Generated : {rep['generated']}   Host: {rep.get('host', '')}")
    L.append(f"Score     : {s['score']}/100  Grade {s['grade']}")
    L.append("Counts    : " + ", ".join(f"{k}={v}" for k, v in s["counts"].items() if k != "pass"))
    L.append("=" * 72)
    L.append("")
    L.append("TARGETS")
    for t in rep["targets"]:
        L.append(f"  [{t['type']}] {t['path']}")
    if rep.get("inventory"):
        L.append("")
        L.append("KEY INVENTORY")
        for k in rep["inventory"]:
            L.append(f"  {'sec' if k.get('secret') else 'pub'} {k.get('keyid', '')} "
                     f"{k.get('algo', '')} {k.get('bits', '')} created {k.get('created', '')} "
                     f"expires {k.get('expires', '')} [{k.get('status', '')}] "
                     f"trust={k.get('ownertrust', '') or '-'} {k.get('uid', '')}")
    L.append("")
    L.append("FINDINGS")
    if not rep["findings"]:
        L.append("  (none)")
    for i, f in enumerate(rep["findings"], 1):
        loc = f["target"] + (f":{f['line']}" if f.get("line") else "")
        L.append(f"  {i:>3}. [{f['severity'].upper()}] {f['rule']} {f['title']}")
        if f.get("detail"):
            L.append(f"       detail  : {f['detail']}")
        if f.get("evidence"):
            L.append(f"       evidence: {f['evidence']}")
        L.append(f"       where   : {loc}")
        L.append(f"       mapping : {f['cwe']} / MITRE ATT&CK {f['mitre']}")
        L.append(f"       fix     : {f['fix']}")
    acts = top_actions(rep)
    if acts:
        L.append("")
        L.append("TOP ACTIONS")
        for f in acts:
            L.append(f"  - {f['fix']}")
    for n in rep.get("notes", []):
        L.append("note: " + n)
    L.append("")
    L.append(f"-- OGpgX by {__author__} — {__website__}")
    return "\n".join(L) + "\n"

def _md_esc(s: Any) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")

def report_to_md(rep: Dict[str, Any]) -> str:
    s = rep["summary"]
    L = [f"# OGpgX audit report", "",
         f"*Generated {rep['generated']} — OGpgX {__version__} ({__website__})*", "",
         f"**Score:** {s['score']}/100 &nbsp; **Grade:** {s['grade']}", "",
         "| Severity | Count |", "|---|---|"]
    for k in ("critical", "high", "medium", "low", "info"):
        L.append(f"| {k} | {s['counts'].get(k, 0)} |")
    L += ["", "## Targets", ""]
    for t in rep["targets"]:
        L.append(f"- `{t['type']}` — `{t['path']}`")
    if rep.get("inventory"):
        L += ["", "## Key inventory", "",
              "| Key | Algo | Bits | Created | Expires | Status | Trust | UID |",
              "|---|---|---|---|---|---|---|---|"]
        for k in rep["inventory"]:
            L.append("| " + " | ".join(_md_esc(x) for x in (
                ("sec " if k.get("secret") else "pub ") + str(k.get("keyid", "")),
                k.get("algo", ""), k.get("bits", ""), k.get("created", ""),
                k.get("expires", ""), k.get("status", ""), k.get("ownertrust", "") or "-",
                k.get("uid", ""))) + " |")
    L += ["", "## Findings", ""]
    if not rep["findings"]:
        L.append("_No findings._")
    for f in rep["findings"]:
        loc = f["target"] + (f":{f['line']}" if f.get("line") else "")
        L.append(f"### [{f['severity'].upper()}] {f['rule']} — {_md_esc(f['title'])}")
        L.append("")
        if f.get("detail"):
            L.append(f"- **Detail:** {_md_esc(f['detail'])}")
        if f.get("evidence"):
            L.append(f"- **Evidence:** `{_md_esc(f['evidence'])}`")
        L.append(f"- **Location:** `{_md_esc(loc)}`")
        L.append(f"- **Mapping:** {f['cwe']} · MITRE ATT&CK {f['mitre']}")
        L.append(f"- **Remediation:** {_md_esc(f['fix'])}")
        L.append("")
    return "\n".join(L) + "\n"

def report_to_json(rep: Dict[str, Any]) -> str:
    data = dict(rep)
    return json.dumps(data, indent=2, default=str)

def report_to_csv(rep: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "rule", "title", "category", "target", "line",
                "detail", "evidence", "cwe", "mitre", "fix"])
    for f in rep["findings"]:
        w.writerow([f["severity"], f["rule"], f["title"], f["category"], f["target"],
                    f["line"], f["detail"], f["evidence"], f["cwe"], f["mitre"], f["fix"]])
    return buf.getvalue()

def report_to_sarif(rep: Dict[str, Any]) -> str:
    used = sorted({f["rule"] for f in rep["findings"]})
    rules = []
    for rid in used:
        r = RULES.get(rid, {})
        rules.append({
            "id": rid, "name": rid.replace("-", ""),
            "shortDescription": {"text": r.get("title", rid)},
            "help": {"text": r.get("fix", "")},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(r.get("severity", "info"), "note")},
            "properties": {"tags": [r.get("cwe", ""), "MITRE-" + r.get("mitre", ""),
                                    r.get("category", "")],
                           "security-severity": {"critical": "9.5", "high": "7.5", "medium": "5.0",
                                                 "low": "2.5", "info": "0.5"}.get(r.get("severity", "info"), "0.5")},
        })
    results = []
    for f in rep["findings"]:
        loc: Dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": f["target"] or "unknown"}}}
        if f.get("line"):
            loc["physicalLocation"]["region"] = {"startLine": int(f["line"])}
        msg = f["title"] + (" — " + f["detail"] if f.get("detail") else "")
        results.append({"ruleId": f["rule"], "level": _SARIF_LEVEL.get(f["severity"], "note"),
                        "message": {"text": msg}, "locations": [loc],
                        "properties": {"severity": f["severity"], "evidence": f.get("evidence", ""),
                                       "cwe": f["cwe"], "mitre": f["mitre"]}})
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "OGpgX", "version": __version__,
                                "informationUri": "https://" + __website__, "rules": rules}},
            "results": results,
            "invocations": [{"executionSuccessful": True, "endTimeUtc": stamp(utc=True).replace(" ", "T") + "Z"}],
        }],
    }
    return json.dumps(sarif, indent=2)

EXPORTERS = {"txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"),
             "json": (report_to_json, ".json"), "csv": (report_to_csv, ".csv"),
             "sarif": (report_to_sarif, ".sarif")}

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import List, Optional, Tuple

from .colours import set_no_color
from .config import CONFIG
from .demo import run_demo
from .exporters import EXPORTERS, report_to_txt
from .live import live_listing
from .meta import __edition__, __version__, __website__
from .modules import explain_rule, module_rules
from .parse_conf import detect_conf_kind
from .render import render_report
from .report import add_armored, add_conf, add_homedir, add_listing, finalize, new_report
from .rules_catalog import RULES
from .severity import SEVERITIES, sev_at_least
from .templates import TEMPLATES
from .ui import print_header

_EPILOG = """examples:
  OGpgX --scan                               audit ~/.gnupg (read-only)
  OGpgX --homedir /mnt/img/home/u/.gnupg     audit an offline homedir copy
  OGpgX --conf gpg.conf --conf gpg-agent.conf
  OGpgX --listing keys.txt --fail-on high    CI gate on colon listing
  OGpgX --key partner.asc                    inspect an armored public key
  OGpgX --scan --live --format sarif -o gpg.sarif
  OGpgX --list-rules | OGpgX --explain GPG-C001
  OGpgX --demo                               built-in self-test

exit codes: 0 ok, 1 error, 2 --fail-on threshold hit, 3 demo expectation missed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _read_input(path: str) -> Tuple[str, str]:
    if path == "-":
        return sys.stdin.read(), "stdin"
    p = Path(path).expanduser()
    if not p.is_file():
        raise FileNotFoundError(f"file not found: {p}")
    raw = p.read_bytes()[:16 * 1024 * 1024]
    if raw[:1] and raw[0] & 0x80:
        return raw.decode("latin-1"), str(p)
    return raw.decode("utf-8", errors="replace"), str(p)

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OGpgX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OGpgX — offline GnuPG / OpenPGP keyring & configuration auditor")
    parser.add_argument("--homedir", metavar="DIR", action="append", default=[],
                        help="scan a GnuPG homedir tree (repeatable)")
    parser.add_argument("--conf", metavar="FILE", action="append", default=[],
                        help="audit gpg.conf / gpg-agent.conf / dirmngr.conf (auto-detected)")
    parser.add_argument("--conf-type", choices=["auto", "gpgconf", "agent", "dirmngr"],
                        default="auto", help="force conf type for --conf files")
    parser.add_argument("--listing", metavar="FILE", action="append", default=[],
                        help="gpg --with-colons listing file ('-' = stdin)")
    parser.add_argument("--key", metavar="FILE", action="append", default=[],
                        help="ASCII-armored (or binary) OpenPGP key file")
    parser.add_argument("--scan", action="store_true",
                        help="scan the default homedir (~/.gnupg or $GNUPGHOME)")
    parser.add_argument("--live", action="store_true",
                        help="also run read-only 'gpg --with-colons --list-keys' if gpg exists")
    parser.add_argument("--min-severity", choices=SEVERITIES[:-1], default=None,
                        help="hide findings below this severity")
    parser.add_argument("--fail-on", choices=SEVERITIES[:-1], default=None,
                        help="exit 2 if any finding at/above this severity")
    parser.add_argument("--format", choices=list(EXPORTERS), default=None,
                        help="output format (default: coloured console)")
    parser.add_argument("-o", "--output", metavar="FILE", help="write formatted report to FILE")
    parser.add_argument("--txt", metavar="FILE", help="also export TXT to FILE")
    parser.add_argument("--md", metavar="FILE", help="also export Markdown to FILE")
    parser.add_argument("--json", metavar="FILE", help="also export JSON to FILE")
    parser.add_argument("--csv", metavar="FILE", help="also export CSV to FILE")
    parser.add_argument("--sarif", metavar="FILE", help="also export SARIF to FILE")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule ID")
    parser.add_argument("--template", choices=list(TEMPLATES), help="print a hardened template")
    parser.add_argument("--demo", action="store_true", help="run built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="console: findings titles only")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OGpgX {__version__} — {__edition__} ({__website__})")
    a = parser.parse_args(argv)

    if a.no_color:
        set_no_color(True)
    if a.list_rules:
        if a.format == "json":
            return _emit(json.dumps(RULES, indent=2), a.output)
        module_rules()
        return 0
    if a.explain:
        return 0 if explain_rule(a.explain.upper()) else 1
    if a.template:
        return _emit(TEMPLATES[a.template], a.output)
    if a.demo:
        return run_demo(verbose=not a.quiet)

    homes = list(a.homedir)
    if a.scan and not homes:
        homes.append(os.environ.get("GNUPGHOME") or str(CONFIG.get("default_homedir")))
    if not (homes or a.conf or a.listing or a.key or a.live):
        parser.print_help()
        return 1

    rep = new_report()
    rc = 0
    live_done = False
    for h in homes:
        hp = Path(h).expanduser()
        if not hp.is_dir():
            print(f"[ERROR] homedir not found: {hp}", file=sys.stderr)
            rc = 1
            continue
        add_homedir(rep, hp, live=a.live)
        live_done = live_done or a.live
    for c in a.conf:
        try:
            text, tgt = _read_input(c)
        except (OSError, FileNotFoundError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            rc = 1
            continue
        kind = a.conf_type if a.conf_type != "auto" else detect_conf_kind(tgt, text)
        add_conf(rep, text, kind, tgt)
    for l in a.listing:
        try:
            text, tgt = _read_input(l)
        except (OSError, FileNotFoundError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            rc = 1
            continue
        add_listing(rep, text, tgt)
    for k in a.key:
        try:
            text, tgt = _read_input(k)
        except (OSError, FileNotFoundError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            rc = 1
            continue
        add_armored(rep, text, tgt)
    if a.live and not live_done:
        txt, e = live_listing(None)
        if e:
            rep["notes"].append("live: " + e)
            print(f"[!] live: {e}", file=sys.stderr)
        if txt.strip():
            add_listing(rep, txt, "live:default")
    if not rep["targets"]:
        return rc or 1

    finalize(rep, a.min_severity or str(CONFIG.get("min_severity", "info")))
    if a.format:
        r = _emit(EXPORTERS[a.format][0](rep), a.output)
        rc = rc or r
    else:
        print_header("OGpgX audit")
        render_report(rep, verbose=not a.quiet)
        if a.output:
            rc = rc or _emit(report_to_txt(rep), a.output)
    for key in ("txt", "md", "json", "csv", "sarif"):
        dest = getattr(a, key)
        if dest:
            rc = rc or _emit(EXPORTERS[key][0](rep), dest)
    if a.fail_on:
        hit = [f for f in rep["findings"] if sev_at_least(f["severity"], a.fail_on)]
        if hit:
            print(f"[FAIL] {len(hit)} finding(s) at or above '{a.fail_on}'", file=sys.stderr)
            return 2
    return rc

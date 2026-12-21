from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from .colours import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, _LAST, save_config
from .homedir import classify_private_key_file
from .live import gpg_available, live_listing
from .meta import __author__, __edition__, __version__, __website__
from .parse_conf import parse_conf, read_text_safe
from .parse_listing import parse_colon_listing
from .render import render_report, render_summary, top_actions
from .report import add_armored, add_conf, add_homedir, add_listing, finalize, new_report, run_with_spinner
from .rules_catalog import RULES, RULE_INDEX_BY_CAT
from .save_export import offer_clipboard, offer_export, offer_save
from .severity import CATEGORIES, SEVERITIES, _SEV_COLOR, sev_label
from .templates import TEMPLATES
from .ui import ask, confirm, err, hint, info, ok, print_header, section, table, warn

def _ask_path(prompt: str, default: str = "", must_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt, default).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err(f"Not a directory: {p}")
        return None
    if not must_dir and not p.is_file():
        err(f"File not found: {p}")
        return None
    return p

def _read_paste(prompt: str) -> str:
    info(prompt)
    hint("Finish with a line containing only 'EOF' (or Ctrl-D).")
    lines: List[str] = []
    while True:
        try:
            ln = input()
        except EOFError:
            break
        if ln.strip() == "EOF":
            break
        lines.append(ln)
    return "\n".join(lines) + "\n"

def _finish(rep: Dict[str, Any], label: str, verbose: bool = True) -> None:
    finalize(rep, str(CONFIG.get("min_severity", "info")))
    render_report(rep, verbose)
    acts = top_actions(rep)
    if acts:
        section("Top remediation actions")
        for f in acts:
            print(f"  │ {color('→', C.GREEN)} {f['fix']}")
    _LAST["report"] = rep
    offer_export(rep, label)

def module_homedir() -> None:
    print_header("Full Homedir Audit (read-only)")
    home = _ask_path("GnuPG homedir", str(CONFIG.get("default_homedir")), must_dir=True)
    if not home:
        return
    live = False
    if gpg_available():
        live = confirm("Also run read-only 'gpg --list-keys' against it?", False)
    rep = new_report()
    run_with_spinner(add_homedir, rep, home, live, label="scanning homedir")
    ok(f"Scanned {home}")
    _finish(rep, home.name or "homedir")

def module_conf(kind: str) -> None:
    names = {"gpgconf": "gpg.conf", "agent": "gpg-agent.conf", "dirmngr": "dirmngr.conf"}
    print_header(f"Audit {names[kind]}")
    default = str(Path(str(CONFIG.get("default_homedir"))).expanduser() / names[kind])
    print(f"  {color('[1]', C.GREEN)}  Read file")
    print(f"  {color('[2]', C.GREEN)}  Paste contents")
    ch = ask("Source", "1")
    if ch == "2":
        text, target = _read_paste(f"Paste {names[kind]}:"), "pasted-" + names[kind]
    else:
        p = _ask_path(f"Path to {names[kind]}", default)
        if not p:
            return
        text, target = read_text_safe(p) or "", str(p)
    rep = new_report()
    add_conf(rep, text, kind, target)
    info(f"{len(parse_conf(text))} option line(s) parsed.")
    _finish(rep, names[kind])

def module_listing(paste: bool = False) -> None:
    print_header("Keyring Listing Audit (gpg --with-colons)")
    hint("Create with: gpg --with-colons --fixed-list-mode --with-fingerprint "
         "--with-keygrip -K > sec.txt ; gpg --with-colons --list-keys >> sec.txt")
    if paste:
        text, target = _read_paste("Paste colon listing:"), "pasted-listing"
    else:
        p = _ask_path("Listing file")
        if not p:
            return
        text, target = read_text_safe(p) or "", str(p)
    keys = parse_colon_listing(text)
    info(f"{len(keys)} primary key(s) parsed.")
    rep = new_report()
    add_listing(rep, text, target)
    _finish(rep, "listing")

def module_armor() -> None:
    print_header("Armored Key Inspector (packet walk, never decrypts)")
    print(f"  {color('[1]', C.GREEN)}  Read .asc / .gpg file")
    print(f"  {color('[2]', C.GREEN)}  Paste armored block")
    ch = ask("Source", "1")
    if ch == "2":
        text, target = _read_paste("Paste -----BEGIN PGP ... block:"), "pasted-key"
    else:
        p = _ask_path("Key file")
        if not p:
            return
        try:
            raw = p.read_bytes()[:8 * 1024 * 1024]
        except OSError as e:
            err(str(e))
            return
        text = raw.decode("latin-1") if raw[:1] and raw[0] & 0x80 else raw.decode("utf-8", errors="replace")
        target = str(p)
    rep = new_report()
    add_armored(rep, text, target)
    _finish(rep, "armored-key")

def module_live() -> None:
    print_header("Live Keyring (read-only gpg listing)")
    gpg = gpg_available()
    if not gpg:
        err("gpg not found in PATH — export a listing on the target and use option 5.")
        return
    info(f"Using {gpg} with --list-keys / --list-secret-keys only (no write operations).")
    home = ask("Homedir (blank = gpg default)", "")
    rep = new_report()
    txt, e = run_with_spinner(live_listing, home or None, label="gpg --list-keys")
    if e:
        warn(e)
    if not txt.strip():
        err("No listing output.")
        return
    grips: Optional[Dict[str, bool]] = None
    hd = Path(home).expanduser() if home else Path(str(CONFIG.get("default_homedir"))).expanduser()
    if (hd / "private-keys-v1.d").is_dir():
        grips = {}
        for kf in (hd / "private-keys-v1.d").glob("*.key"):
            grips[kf.stem.upper()] = classify_private_key_file(kf) != "unprotected"
    add_listing(rep, txt, "live:" + (home or "default"), grips)
    _finish(rep, "live")

def module_rules() -> None:
    print_header("Rule Catalogue")
    for cat, name in CATEGORIES.items():
        section(f"{name} ({len(RULE_INDEX_BY_CAT.get(cat, []))})")
        rows = []
        for rid in RULE_INDEX_BY_CAT.get(cat, []):
            r = RULES[rid]
            rows.append([color(rid, C.CYAN), color(r["severity"], _SEV_COLOR[r["severity"]]),
                         r["cwe"], r["mitre"], r["title"]])
        table(["Rule", "Sev", "CWE", "MITRE", "Title"], rows, max_col=60)
    print()
    info(f"{len(RULES)} rules total.")

def module_explain() -> None:
    print_header("Explain a Rule")
    rid = ask("Rule ID (e.g. GPG-C001)").upper()
    explain_rule(rid)

def explain_rule(rid: str) -> bool:
    r = RULES.get(rid)
    if not r:
        err(f"Unknown rule {rid}")
        return False
    section(rid)
    print(f"  │ Title     : {color(r['title'], C.WHITE + C.BOLD)}")
    print(f"  │ Category  : {CATEGORIES.get(r['category'], r['category'])}")
    print(f"  │ Severity  : {sev_label(r['severity'])}")
    print(f"  │ CWE       : {r['cwe']}")
    print(f"  │ MITRE     : {r['mitre']}")
    print(f"  │ Fix       : {color(r['fix'], C.GREEN)}")
    return True

def module_templates() -> None:
    print_header("Hardened Configuration Templates")
    keys = list(TEMPLATES)
    for i, k in enumerate(keys, 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {k}")
    ch = ask("Template", "1")
    try:
        name = keys[int(ch) - 1]
    except (ValueError, IndexError):
        err("Invalid choice.")
        return
    section(name)
    for ln in TEMPLATES[name].splitlines():
        clr = C.DIM if ln.startswith("#") else C.GREEN
        print("  │ " + color(ln, clr))
    hint("OGpgX never writes into your homedir — save the template and review before use.")
    offer_save(TEMPLATES[name], name + ".ogpgx", ask_first=True)
    offer_clipboard(TEMPLATES[name])

def module_export_last() -> None:
    print_header("Export Last Report")
    rep = _LAST.get("report")
    if not rep:
        warn("No report in this session yet.")
        return
    render_summary(rep)
    offer_export(rep, "last")

def module_settings() -> None:
    print_header("Settings")
    while True:
        rows = [[color(str(i), C.GREEN), k, str(v)] for i, (k, v) in enumerate(CONFIG.items(), 1)]
        table(["#", "Key", "Value"], rows, max_col=60)
        print()
        ch = ask("Number to edit (R=reset, blank=back)", "").upper()
        if not ch:
            return
        if ch == "R":
            if confirm("Reset all settings to defaults?", False):
                CONFIG.clear()
                CONFIG.update(_DEFAULT_CONFIG)
                save_config(CONFIG) and ok("Defaults restored.")
            continue
        try:
            key = list(CONFIG)[int(ch) - 1]
        except (ValueError, IndexError):
            err("Invalid choice.")
            continue
        cur = CONFIG[key]
        val = ask(f"New value for {key}", str(cur))
        try:
            if isinstance(cur, bool):
                newv: Any = val.lower() in ("1", "true", "yes", "y", "on")
            elif isinstance(cur, int):
                newv = int(val)
            elif isinstance(cur, float):
                newv = float(val)
            else:
                newv = val
        except ValueError:
            err("Invalid value type.")
            continue
        if key == "min_severity" and newv not in SEVERITIES:
            err("min_severity must be one of: " + ", ".join(SEVERITIES))
            continue
        CONFIG[key] = newv
        if save_config(CONFIG):
            ok(f"{key} = {newv}  (saved to {_CONFIG_FILE})")

def module_about() -> None:
    print_header("About OGpgX")
    print()
    info(f"Version : {__version__} — {__edition__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : GPL-3.0")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"gpg     : {gpg_available() or 'not found (offline mode only)'}")
    print()
    section("Rule coverage")
    for cat, name in CATEGORIES.items():
        n = len(RULE_INDEX_BY_CAT.get(cat, []))
        print(f"  │ {name:<24} {color('■' * n, C.CYAN)} {n}")
    print()
    hint("Read-only by design: OGpgX never modifies keyrings or configuration.")
    hint("Secret key material is never parsed or decrypted — only headers/S2K octets.")
    hint("Scoring: start at 100, subtract per finding; any critical caps at grade E.")

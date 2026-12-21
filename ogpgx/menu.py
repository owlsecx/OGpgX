from __future__ import annotations

import sys
import time

from .colours import C, clear, color, no_color, pause, terminal_width
from .demo import run_demo
from .meta import __website__
from .modules import module_about, module_armor, module_conf, module_explain, module_export_last, module_homedir, module_listing, module_live, module_rules, module_settings, module_templates
from .ui import banner, err, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Homedir Audit",       "full --homedir scan: confs, perms, keys"),
    ("2",  C.GREEN,   "gpg.conf Audit",      "digest/cipher prefs, MDC, keyserver"),
    ("3",  C.GREEN,   "gpg-agent.conf",      "cache TTLs, loopback, pinentry"),
    ("4",  C.GREEN,   "dirmngr.conf",        "keyserver transport & privacy"),
    ("5",  C.CYAN,    "Listing File",        "gpg --with-colons output file"),
    ("6",  C.CYAN,    "Paste Listing",       "paste colon listing"),
    ("7",  C.CYAN,    "Armored Key",         "packet walk: algo, size, S2K, prefs"),
    ("8",  C.CYAN,    "Live Keyring",        "read-only gpg --list-keys"),
    ("9",  C.MAGENTA, "Rule Catalogue",      "all rules with CWE / MITRE"),
    ("10", C.MAGENTA, "Explain Rule",        "details for one rule ID"),
    ("11", C.MAGENTA, "Hardened Templates",  "secure gpg / agent / dirmngr confs"),
    ("12", C.BLUE,    "Export Last Report",  "TXT / MD / JSON / CSV / SARIF"),
    ("13", C.BLUE,    "Demo / Self-test",    "temp weak homedir, verify detections"),
    ("S",  C.YELLOW,  "Settings",            "TTL policy, RSA minimum, save dir ..."),
    ("A",  C.YELLOW,  "About",               "version & rule coverage"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_homedir,
    "2":  lambda: module_conf("gpgconf"),
    "3":  lambda: module_conf("agent"),
    "4":  lambda: module_conf("dirmngr"),
    "5":  lambda: module_listing(False),
    "6":  lambda: module_listing(True),
    "7":  module_armor,
    "8":  module_live,
    "9":  module_rules,
    "10": module_explain,
    "11": module_templates,
    "12": module_export_last,
    "13": lambda: run_demo(True),
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)

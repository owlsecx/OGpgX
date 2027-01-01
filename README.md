<h1 align="center">🦉 OGpgX</h1>

<p align="center"><b>Offline GnuPG / OpenPGP Keyring Auditor</b><br/>
gpg.conf · gpg-agent.conf · dirmngr.conf · keyrings · colon listings · armored keys · homedir perms</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OCipher-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OCipher"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OGpgX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **READ-ONLY.** OGpgX parses configuration, keyring listings and armored
> keys and reports — it **never decrypts anything**, never imports keys and
> never modifies your homedir. The optional live listing only runs
> `gpg --with-colons --list-keys`.

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems and data you own or have
> explicit written permission to assess. Unauthorised use is illegal.

## 📌 Overview

OGpgX is an **offline GnuPG / OpenPGP auditor**. It parses `gpg.conf`,
`gpg-agent.conf` and `dirmngr.conf` and audits **crypto preferences** (SHA1/MD5,
3DES/CAST5/IDEA/Blowfish, weak S2K, MDC overrides), **key-generation policy**
(`default-new-key-algo`), **privacy** (`auto-key-retrieve`, cleartext `hkp://`,
emitted version strings) and **agent** cache TTL / loopback / preset passphrase.
It reads `gpg --with-colons` listings (weak key sizes, DSA/Elgamal,
expired/revoked-yet-trusted keys, misplaced ultimate trust, v3 keys, SHA1
self-sigs), parses **ASCII armor** with CRC24 verification and walks OpenPGP
packets read-only, and scans a **homedir tree** for permission / ownership
problems. Findings carry **CWE + MITRE ATT&CK** mappings, and reports export to
**TXT / Markdown / JSON / CSV / SARIF 2.1.0**.

## 💭 Why I built this

GnuPG's security posture is spread across config files, the trust database, key
metadata and file permissions — and the dangerous settings (`ignore-mdc-error`,
`trust-model always`, a world-readable `private-keys-v1.d`) are exactly the ones
you never look at twice. I wanted an auditor that reads the config, the colon
listings and the armored keys, walks the packets without ever decrypting, checks
the homedir permissions, and maps everything to CWE / MITRE with a hardened
template to copy from — all offline, so it's safe to run against an exported
keyring on any box.

## ✨ Features

- **Config** — gpg.conf / gpg-agent.conf / dirmngr.conf; weak hashes/ciphers, S2K, MDC, key-gen policy, privacy, agent cache/loopback
- **Listings** — `gpg --with-colons`: weak key sizes, DSA/Elgamal, expired/revoked-yet-trusted, misplaced ultimate trust, v3 keys, SHA1 self-sigs
- **Armor** — ASCII-armor reader with CRC24 verification + read-only OpenPGP packet walker (version, algo, creation, key-id, fingerprint, signature subpackets)
- **Homedir** — permissions on homedir, `private-keys-v1.d`, `secring.gpg`, unprotected key files, revocation certs, ownership
- **Live** — optional read-only `gpg --list-keys`
- **Mapping** — CWE + MITRE ATT&CK, severity, remediation; hardened template generator
- **Export** — TXT / Markdown / JSON / CSV / SARIF 2.1.0
- Built-in `--demo` self-test (temp homedir), full CLI mode and an interactive TUI

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OGpgX.git
cd OGpgX
pip install .           # installs the `OGpgX` command
# or: python3 -m ogpgx
```

Pure standard library — no third-party dependencies.

## 🚀 Usage

```bash
OGpgX                                      # interactive TUI
OGpgX --scan                               # audit the default homedir (~/.gnupg)
OGpgX --homedir /mnt/case/.gnupg           # scan a homedir tree
OGpgX --conf gpg.conf                      # audit a config file
OGpgX --listing keys.txt                   # audit a --with-colons listing
OGpgX --key pubkey.asc                     # read & audit an armored key
OGpgX --conf gpg.conf --format sarif -o ogpgx.sarif
OGpgX --conf gpg.conf --fail-on high        # CI gate (exit 2)
OGpgX --explain GPG-C001                     # explain a rule
OGpgX --template gpg.conf                     # print a hardened template
OGpgX --demo                                 # built-in self-test
```

## 🗂️ Project layout

A Python package (`ogpgx/`): `colours`, `ui`, `config`, `severity`,
`rules_catalog`, `finding`, `algos`, `parse_conf`, `audit_conf`,
`parse_listing`, `audit_listing`, `armor`, `packets`, `audit_armored`,
`homedir`, `live`, `report`, `render`, `exporters`, `templates`, `save_export`,
`demo`, `modules`, `menu`, `cli` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OGpgX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).

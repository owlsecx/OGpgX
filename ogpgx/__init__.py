# OGpgX — Offline GnuPG / OpenPGP Keyring Auditor
# Tolerant parsers for gpg.conf, gpg-agent.conf and dirmngr.conf; a crypto
# preference auditor (weak hashes/ciphers, S2K, MDC, key-gen policy, privacy
# options, agent cache / loopback); a `gpg --with-colons` listing parser (weak
# key sizes, DSA/Elgamal, expired/revoked-yet-trusted keys, misplaced ultimate
# trust, v3 keys, SHA1 self-sigs); an ASCII-armor reader with CRC24 and a
# read-only OpenPGP packet walker; a homedir permission/ownership scan; optional
# read-only live listing. CWE + MITRE mapping, hardened templates and
# TXT / Markdown / JSON / CSV / SARIF 2.1.0 exports. Never decrypts anything.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"

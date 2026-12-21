from __future__ import annotations

import base64
import hashlib
import os
import shutil
import struct
import tempfile
import time
import traceback
from pathlib import Path

from .armor import crc24
from .colours import C, color
from .config import _LAST
from .render import render_summary
from .report import add_armored, add_homedir, finalize, new_report
from .severity import sev_at_least
from .templates import TEMPLATES
from .ui import err, info, ok, print_header, section

DEMO_WEAK_GPG_CONF = """# deliberately weak gpg.conf (OGpgX demo)
allow-weak-digest-algos
personal-digest-preferences SHA1 SHA256
personal-cipher-preferences CAST5 3DES AES
cert-digest-algo SHA1
keyid-format short
emit-version
keyserver hkp://pool.sks-keyservers.net
keyserver-options auto-key-retrieve honor-keyserver-url
default-new-key-algo rsa1024
this line is : not valid ### garbage
"""

DEMO_WEAK_AGENT_CONF = """default-cache-ttl 86400
max-cache-ttl 604800
allow-preset-passphrase
allow-loopback-pinentry
min-passphrase-len 4
"""

def _demo_listing(now: int) -> str:
    y = 365 * 86400
    old_c, old_e = now - 12 * y, now - 6 * y
    fp1 = "0123456789ABCDEF0123456789ABCDEF01234567"
    fp2 = "89ABCDEF0123456789ABCDEF0123456789ABCDEF"
    fp3 = "FEDCBA9876543210FEDCBA9876543210FEDCBA98"
    rows = [
        "tru::1:" + str(now) + ":0:3:1:5",
        f"pub:e:1024:1:{fp1[-16:]}:{old_c}:{old_e}::f:::scESC::::::23::0:",
        f"fpr:::::::::{fp1}:",
        f"uid:e::::{old_c}::AAAA::Old Weak Key <old@example.org>::::::::::0:",
        f"sub:e:1024:1:1111222233334444:{old_c}:{old_e}:::::e::::::23:",
        f"pub:f:1024:1:{fp2[-16:]}:{now - 5 * y}:::f:::escaESC::::::23::0:",
        f"fpr:::::::::{fp2}:",
        f"uid:f::::{now - 5 * y}::BBBB::Legacy Partner <partner@example.org>::::::::::0:",
        f"sub:f:1024:1:5555666677778888:{now - 5 * y}::::::e::::::23:",
        f"sec:u:255:22:{fp3[-16:]}:{now - y}:{now + y}::u:::scESC:::+:::ed25519:::0:",
        f"fpr:::::::::{fp3}:",
        f"uid:u::::{now - y}::CCCC::Khaled Demo <demo@owlsec.org>::::::::::0:",
        f"ssb:u:255:18:9999AAAABBBBCCCC:{now - y}:{now + y}:::::e:::+:::cv25519::",
        "garbage line without colons",
        "pub:broken",
    ]
    return "\n".join(rows) + "\n"

def _demo_armored_key(now: int) -> str:
    """Build a synthetic RSA-1024 v4 public key + UID + SHA1 self-sig."""
    created = now - 8 * 365 * 86400
    n = int.from_bytes(hashlib.sha512(b"ogpgx-demo-modulus").digest() * 2, "big") | (1 << 1023) | 1
    nb = n.to_bytes(128, "big")
    body = (b"\x04" + struct.pack(">I", created) + b"\x01" + struct.pack(">H", 1024) + nb
            + struct.pack(">H", 17) + (65537).to_bytes(3, "big"))
    def pkt(tag: int, data: bytes) -> bytes:
        return bytes([0xC0 | tag, 255]) + struct.pack(">I", len(data)) + data
    uid = b"Demo Weak <weak@example.org>"
    hashed = (b"\x05\x02" + struct.pack(">I", created)
              + b"\x02\x1b\x03"
              + b"\x04\x0b\x02\x03\x09"           # pref sym: 3DES CAST5 AES256
              + b"\x03\x15\x02\x08")              # pref hash: SHA1 SHA256
    fp = hashlib.sha1(b"\x99" + struct.pack(">H", len(body)) + body).digest()  # noqa: S324
    unhashed = b"\x09\x10" + fp[-8:]
    sig = (b"\x04\x13\x01\x02" + struct.pack(">H", len(hashed)) + hashed
           + struct.pack(">H", len(unhashed)) + unhashed + b"\xab\xcd"
           + struct.pack(">H", 1024) + nb)
    data = pkt(6, body) + pkt(13, uid) + pkt(2, sig)
    b64 = base64.b64encode(data).decode()
    crc = base64.b64encode(crc24(data).to_bytes(3, "big")).decode()
    lines = ["-----BEGIN PGP PUBLIC KEY BLOCK-----", "Version: GnuPG v1.4.11 (GNU/Linux)",
             "Comment: OGpgX synthetic demo key", ""]
    lines += [b64[i:i + 64] for i in range(0, len(b64), 64)]
    lines += ["=" + crc, "-----END PGP PUBLIC KEY BLOCK-----", ""]
    return "\n".join(lines)

def run_demo(verbose: bool = True) -> int:
    """Self-test: weak homedir + listing + armored key + hardened confs."""
    now = int(time.time())
    tmp = Path(tempfile.mkdtemp(prefix="ogpgx-demo-"))
    rc = 0
    try:
        home = tmp / "gnupg-weak"
        home.mkdir()
        (home / "gpg.conf").write_text(DEMO_WEAK_GPG_CONF, encoding="utf-8")
        (home / "gpg-agent.conf").write_text(DEMO_WEAK_AGENT_CONF, encoding="utf-8")
        (home / "dirmngr.conf").write_text("keyserver hkp://keys.example.net\nallow-version-check\n",
                                           encoding="utf-8")
        pk = home / "private-keys-v1.d"
        pk.mkdir()
        grip = "A" * 40
        (pk / (grip + ".key")).write_text(
            "Created: 20100101T000000\nKey: (private-key (rsa (n #00AB#) (e #010001#)))\n",
            encoding="utf-8")
        (pk / ("B" * 40 + ".key")).write_text(
            "Key: (protected-private-key (ecc (curve Ed25519)(protected openpgp-s2k3-ocb-aes)))\n",
            encoding="utf-8")
        (home / "secring.gpg").write_bytes(b"\x95\x01\x00" + b"\x00" * 64)
        (home / "listing.txt").write_text(_demo_listing(now), encoding="utf-8")
        os.chmod(home, 0o755)
        os.chmod(pk, 0o755)
        os.chmod(pk / (grip + ".key"), 0o644)
        os.chmod(home / "secring.gpg", 0o644)
        os.chmod(home / "gpg.conf", 0o666)
        key_file = tmp / "weak.asc"
        key_file.write_text(_demo_armored_key(now), encoding="utf-8")
        hard = tmp / "gnupg-hard"
        hard.mkdir(mode=0o700)
        for name, txt in TEMPLATES.items():
            (hard / name).write_text(txt, encoding="utf-8")

        rep = new_report()
        add_homedir(rep, home, now=now)
        add_armored(rep, key_file.read_text(encoding="utf-8"), str(key_file), now=now)
        finalize(rep)
        hrep = new_report()
        add_homedir(hrep, hard, now=now)
        finalize(hrep, "medium")

        expected = {
            "GPG-C001": "allow-weak-digest-algos", "GPG-C003": "SHA1 digest preference",
            "GPG-C004": "CAST5/3DES cipher preference", "GPG-C006": "SHA1 cert digest",
            "GPG-C011": "rsa1024 default-new-key-algo", "GPG-C012": "auto-key-retrieve",
            "GPG-C014": "cleartext hkp keyserver", "GPG-C019": "short key IDs",
            "GPG-D001": "dirmngr cleartext keyserver", "GPG-A002": "max-cache-ttl 7 days",
            "GPG-A005": "allow-preset-passphrase", "GPG-L001": "RSA-1024 primary",
            "GPG-L002": "RSA-1024 encryption subkey", "GPG-L004": "expired key still trusted",
            "GPG-H001": "homedir 0755", "GPG-H002": "private-keys-v1.d 0755",
            "GPG-H003": "key file 0644", "GPG-H004": "unprotected key file",
            "GPG-H006": "secring.gpg 0644", "GPG-H007": "gpg.conf 0666",
            "GPG-K001": "armor Version header", "GPG-K003": "RSA-1024 in armored key",
            "GPG-K006": "SHA1 self-signature", "GPG-K007": "3DES/SHA1 preferences",
        }
        got = {f["rule"] for f in rep["findings"]}
        print_header("OGpgX — Demo / Self-test")
        info(f"Temp tree: {tmp}")
        section("Expected detections (weak homedir, listing, armored key)")
        missed = 0
        for rid, what in expected.items():
            if rid in got:
                print(f"  │ {color('[✔]', C.GREEN)} {rid:<9} {what}")
            else:
                print(f"  │ {color('[✘]', C.RED)} {rid:<9} {what}  {color('MISSED', C.RED + C.BOLD)}")
                missed += 1
        section("Packet walker")
        kinv = [k for k in rep["inventory"] if k.get("version") == 4]
        if kinv and kinv[0].get("bits") == 1024 and len(kinv[0].get("fpr", "")) == 40:
            print(f"  │ {color('[✔]', C.GREEN)} v4 RSA-1024 fingerprint {kinv[0]['fpr']}")
        else:
            print(f"  │ {color('[✘]', C.RED)} packet walker did not decode demo key")
            missed += 1
        crc_ok = all(b.get("crc_ok") for b in rep["packets"])
        print(f"  │ {color('[✔]' if crc_ok else '[✘]', C.GREEN if crc_ok else C.RED)} CRC24 verified")
        if not crc_ok:
            missed += 1
        section("Hardened configuration (must have no medium+ findings)")
        bad = [f for f in hrep["findings"] if sev_at_least(f["severity"], "medium")]
        if bad:
            for f in bad:
                print(f"  │ {color('[✘]', C.RED)} {f['rule']} {f['title']} ({f['target']})")
            missed += len(bad)
        else:
            print(f"  │ {color('[✔]', C.GREEN)} hardened gpg.conf / gpg-agent.conf / dirmngr.conf clean")
        if verbose:
            render_summary(rep)
        print()
        if missed:
            err(f"Self-test FAILED — {missed} expectation(s) not met.")
            rc = 3
        else:
            ok(f"Self-test passed — {len(expected)} detections confirmed, "
               f"{rep['summary']['total']} findings total, grade {rep['summary']['grade']}.")
        _LAST["report"] = rep
    except Exception as e:
        err(f"Demo crashed: {e}")
        traceback.print_exc()
        rc = 3
    finally:
        try:
            for p in (tmp,):
                for root, dirs, files in os.walk(p):
                    for d in dirs:
                        try:
                            os.chmod(os.path.join(root, d), 0o700)
                        except OSError:
                            pass
            shutil.rmtree(tmp, ignore_errors=True)
        except OSError:
            pass
        if not tmp.exists():
            info("Temp tree removed.")
    return rc

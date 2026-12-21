from __future__ import annotations

HARDENED_GPG_CONF = """# OGpgX hardened gpg.conf — owlsec.org
# Display
keyid-format 0xlong
with-fingerprint
with-subkey-fingerprint
list-options show-uid-validity
verify-options show-uid-validity
no-emit-version
no-comments
no-greeting
# Algorithms
personal-cipher-preferences AES256 AES192 AES
personal-digest-preferences SHA512 SHA384 SHA256
personal-compress-preferences ZLIB BZIP2 ZIP Uncompressed
default-preference-list SHA512 SHA384 SHA256 AES256 AES192 AES ZLIB BZIP2 ZIP Uncompressed
cert-digest-algo SHA512
s2k-digest-algo SHA512
s2k-cipher-algo AES256
s2k-mode 3
s2k-count 65011712
default-new-key-algo ed25519/cert,sign+cv25519/encr
# Trust & keyserver privacy
require-cross-certification
trust-model tofu+pgp
keyserver hkps://keys.openpgp.org
keyserver-options no-honor-keyserver-url include-revoked
auto-key-locate local
"""

HARDENED_AGENT_CONF = """# OGpgX hardened gpg-agent.conf — owlsec.org
default-cache-ttl 600
max-cache-ttl 7200
default-cache-ttl-ssh 600
max-cache-ttl-ssh 7200
ignore-cache-for-signing
enforce-passphrase-constraints
min-passphrase-len 12
min-passphrase-nonalpha 2
pinentry-program /usr/bin/pinentry
"""

HARDENED_DIRMNGR_CONF = """# OGpgX hardened dirmngr.conf — owlsec.org
keyserver hkps://keys.openpgp.org
use-tor
"""

TEMPLATES = {"gpg.conf": HARDENED_GPG_CONF, "gpg-agent.conf": HARDENED_AGENT_CONF,
             "dirmngr.conf": HARDENED_DIRMNGR_CONF}

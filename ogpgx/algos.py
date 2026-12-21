from __future__ import annotations

from typing import Dict

PK_ALGOS: Dict[int, str] = {
    1: "RSA", 2: "RSA-E", 3: "RSA-S", 16: "Elgamal", 17: "DSA",
    18: "ECDH", 19: "ECDSA", 20: "Elgamal-SE", 21: "DH", 22: "EdDSA",
    25: "X25519", 26: "X448", 27: "Ed25519", 28: "Ed448",
}

SYM_ALGOS: Dict[int, str] = {
    0: "PLAIN", 1: "IDEA", 2: "3DES", 3: "CAST5", 4: "BLOWFISH",
    7: "AES128", 8: "AES192", 9: "AES256", 10: "TWOFISH",
    11: "CAMELLIA128", 12: "CAMELLIA192", 13: "CAMELLIA256",
}

HASH_ALGOS: Dict[int, str] = {
    1: "MD5", 2: "SHA1", 3: "RIPEMD160", 8: "SHA256", 9: "SHA384",
    10: "SHA512", 11: "SHA224", 12: "SHA3-256", 14: "SHA3-512",
}

COMP_ALGOS: Dict[int, str] = {0: "Uncompressed", 1: "ZIP", 2: "ZLIB", 3: "BZIP2"}

WEAK_HASHES   = {"MD5", "SHA1", "RIPEMD160", "H1", "H2", "H3", "SHA-1", "RMD160"}
WEAK_CIPHERS  = {"3DES", "CAST5", "IDEA", "BLOWFISH", "S1", "S2", "S3", "S4",
                 "TRIPLEDES", "DES3", "PLAIN"}
GOOD_CURVES   = {"ed25519", "cv25519", "curve25519", "nistp256", "nistp384",
                 "nistp521", "brainpoolp256r1", "brainpoolp384r1",
                 "brainpoolp512r1", "ed448", "cv448", "x25519", "x448"}

# OIDs of common curves (DER content bytes, hex) used by the packet walker
CURVE_OIDS: Dict[str, str] = {
    "2a8648ce3d030107": "nistp256", "2b81040022": "nistp384",
    "2b81040023": "nistp521", "2b2403030208010107": "brainpoolp256r1",
    "2b240303020801010b": "brainpoolp384r1", "2b240303020801010d": "brainpoolp512r1",
    "2b06010401da470f01": "ed25519", "2b060104019755010501": "cv25519",
    "2b8104000a": "secp256k1",
}

def norm_algo_token(tok: str) -> str:
    """Normalise algorithm names (case, dashes) to canonical upper tokens."""
    t = tok.strip().strip('"').strip("'").upper().replace("-", "")
    aliases = {
        "SHA1": "SHA1", "SHA": "SHA1", "RMD160": "RIPEMD160",
        "TRIPLEDES": "3DES", "DES3": "3DES", "CAST": "CAST5",
        "AES128": "AES", "AES": "AES",
    }
    return aliases.get(t, t)

def is_weak_hash(tok: str) -> bool:
    t = norm_algo_token(tok)
    return t in {"MD5", "SHA1", "RIPEMD160", "H1", "H2", "H3"}

def is_weak_cipher(tok: str) -> bool:
    t = norm_algo_token(tok)
    return t in {"3DES", "CAST5", "IDEA", "BLOWFISH", "S1", "S2", "S3", "S4", "S0"}

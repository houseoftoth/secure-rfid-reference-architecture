"""Small wrappers around the `cryptography` library (standard primitives only)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def random_bytes(n: int) -> bytes:
    return os.urandom(n)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha384(data: bytes) -> bytes:
    return hashlib.sha384(data).digest()


def canonical(obj) -> bytes:
    """Deterministic JSON encoding used for every signed record."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def hmac_sha256(key: bytes, *parts: bytes) -> bytes:
    m = hmac.new(key, digestmod=hashlib.sha256)
    for p in parts:
        m.update(len(p).to_bytes(4, "big"))
        m.update(p)
    return m.digest()


def ct_equal(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def zeroize(buf: bytearray) -> None:
    """Best-effort wipe of a mutable buffer (Python cannot guarantee full erasure)."""
    for i in range(len(buf)):
        buf[i] = 0


# --- Application signatures: ECDSA P-256 -------------------------------------
#
# One application-level signature algorithm is used everywhere in this project:
# ECDSA over NIST P-256 with SHA-256. It is the algorithm the ATECC608B secure
# element can verify in hardware (Verify command, external digest + external
# public key). Encodings match the secure-element format:
#   * public key : 64 bytes, X || Y (no 0x04 prefix)
#   * signature  : 64 bytes, r || s (raw, not DER)
# Signing is deterministic (RFC 6979), so results are reproducible and no
# per-signature random nonce is needed.
#
# Firmware images are a separate case: the LPC55S69 ROM bootloader verifies
# RSASSA-PKCS1-v1_5 (RSA-2048/4096) and cannot be changed. See
# docs/SIGNATURE_ARCHITECTURE.md.

SIGNATURE_ALGORITHM = "ECDSA-P256-SHA256"
SIGNATURE_LEN = 64
PUBLIC_KEY_LEN = 64

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)


def p256_generate() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def p256_public_bytes(key) -> bytes:
    pub = key.public_key() if isinstance(key, ec.EllipticCurvePrivateKey) else key
    nums = pub.public_numbers()
    return nums.x.to_bytes(32, "big") + nums.y.to_bytes(32, "big")


def p256_sign(private_key, message: bytes) -> bytes:
    der = private_key.sign(message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def p256_verify(public_raw: bytes, signature: bytes, message: bytes) -> bool:
    if len(public_raw) != PUBLIC_KEY_LEN or len(signature) != SIGNATURE_LEN:
        return False
    try:
        x = int.from_bytes(public_raw[:32], "big")
        y = int.from_bytes(public_raw[32:], "big")
        pub = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        pub.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


# --- AES helpers (OSDP Secure Channel model) ---------------------------------

def aes_cmac(key: bytes, data: bytes) -> bytes:
    c = CMAC(algorithms.AES(key))
    c.update(data)
    return c.finalize()


def aes_ecb_encrypt_block(key: bytes, block: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(block) + enc.finalize()


def aes_ecb_decrypt_block(key: bytes, block: bytes) -> bytes:
    dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return dec.update(block) + dec.finalize()


def aes_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(data) % 16:
        raise ValueError("CBC input must be block aligned")
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(data) + enc.finalize()


def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return dec.update(data) + dec.finalize()


def pad80(data: bytes) -> bytes:
    """ISO/IEC 7816-4 style padding (0x80 followed by zeros) to 16-byte blocks."""
    data = data + b"\x80"
    while len(data) % 16:
        data += b"\x00"
    return data


def unpad80(data: bytes) -> bytes:
    i = len(data) - 1
    while i >= 0 and data[i] == 0:
        i -= 1
    if i < 0 or data[i] != 0x80:
        raise ValueError("bad padding")
    return data[:i]

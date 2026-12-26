#!/usr/bin/env python3
"""Generate ECDSA P-256 manifest vectors from the simulation, then run the C host tests.

Author attribution: Sasha Toth reference architecture.
"""
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from phase1.crypto_utils import p256_generate, p256_public_bytes, p256_sign

OUT = ROOT / "firmware" / "build"
OUT.mkdir(exist_ok=True)


def manifest(version: int, payload: bytes, key, tamper_sig: bool = False) -> bytes:
    digest = hashlib.sha256(payload).digest()
    header = b"P1MF" + struct.pack("<II", version, len(payload)) + digest
    sig = bytearray(p256_sign(key, header))
    if tamper_sig:
        sig[0] ^= 0x01
    return header + bytes(sig)


def main() -> int:
    key = p256_generate()
    other = p256_generate()
    payload = b"phase-1 local model manifest payload"
    good = manifest(3, payload, key)
    bad_sig = manifest(3, payload, key, tamper_sig=True)
    wrong_key_sig = manifest(3, payload, other)
    old = manifest(1, payload, key)
    pub = p256_public_bytes(key)
    (OUT / "vector_pub.bin").write_bytes(pub)
    (OUT / "vector_payload.bin").write_bytes(payload)
    (OUT / "vector_good.bin").write_bytes(good)
    (OUT / "vector_bad_sig.bin").write_bytes(bad_sig)
    (OUT / "vector_wrong_key.bin").write_bytes(wrong_key_sig)
    (OUT / "vector_old.bin").write_bytes(old)
    print("vectors written")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

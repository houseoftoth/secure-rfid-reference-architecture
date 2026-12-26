"""Simulated noisy PUF and code-offset fuzzy extractor (Shared Security Core).

SIMULATION ONLY. The "silicon" here is a seeded pseudo-random bit string with
independent random bit flips standing in for measurement noise. It does not
model SRAM start-up bias, temperature/voltage drift, aging, spatial
correlation, or helper-data manipulation leakage in any physical sense.

Construction (Appendix A.1 of the book), revised for helper-data leakage:
  * Debiasing: raw PUF bits are taken in pairs. A pair is kept only when its two
    bits differ, and the kept bit is the first bit of the pair (von Neumann
    debiasing). Kept bits are close to unbiased even when the raw bits are
    biased, which removes the block-weight leak of a repetition code-offset on
    biased silicon (see docs/PUF_HELPER_DATA_LEAKAGE.md). The public selection
    map records which pairs were kept.
  * Enrollment (Gen): sample reference response, debias it, draw a random
    128-bit secret S, encode S with a repetition code, publish helper data
    W = R_debiased XOR enc(S) together with the selection map and a public HKDF
    salt. The derived key K = HKDF(S, salt) is computed for the verifier
    database and is NOT stored on the credential.
  * No public key-check value is stored. A stored hash of K would let anyone
    holding the credential test guesses offline. Reconstruction reliability is
    judged from the decoder itself (erasures and majority margin); a wrong key
    is rejected later because the verifier's MAC check fails.
  * The enrollment authority signs (device_id || helper_data || ecc_profile ||
    epoch || salt) with its ECDSA P-256 key. The credential holds only the
    authority's PUBLIC key as an immutable trust anchor.
  * Reconstruction (Rep): verify the enrollment-record signature FIRST; only
    then sample a noisy R', compute W XOR R' = enc(S) XOR noise, majority-decode,
    and derive K into a volatile buffer.
"""
from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass, field

from .crypto_utils import (
    canonical,
    p256_public_bytes,
    p256_verify,
    hkdf,
    p256_sign,
    random_bytes,
    xor,
    zeroize,
)

SECRET_BITS = 128
REPETITION = 31  # corrects up to 15 errors per 31-bit block
CODEWORD_BITS = SECRET_BITS * REPETITION  # 3,968 debiased bits
RAW_PUF_BITS = CODEWORD_BITS  # kept for callers that referenced the old name
RAW_POOL_BITS = 32768  # raw bits read before debiasing (16,384 pairs)
MIN_MARGIN = 0.35  # minimum average majority margin accepted by the decoder
ECC_PROFILE = "VN-DEBIASED-REP31-CODEOFFSET-HKDF-SHA256"
RECORD_TYPE = "puf-enrollment-record-v2"


class EnrollmentRecordError(Exception):
    """Enrollment record failed independent signature verification."""


class ReconstructionError(Exception):
    """Key reconstruction failed (e.g. derived key does not match its check value)."""


class SimulatedSiliconPUF:
    """A simulated PUF instance: fixed random reference plus noisy reads."""

    def __init__(self, seed: int | None = None, bias: float = 0.5):
        rng = random.Random(seed)
        n_bytes = (RAW_POOL_BITS + 7) // 8
        raw = bytearray(rng.getrandbits(8) for _ in range(n_bytes))
        if bias != 0.5:
            # Optional crude bias knob for experiments; default is unbiased.
            for i in range(RAW_POOL_BITS):
                if rng.random() > bias:
                    raw[i // 8] &= ~(1 << (i % 8))
                else:
                    raw[i // 8] |= 1 << (i % 8)
        self._reference = bytes(raw)
        self._noise_rng = random.Random(None if seed is None else seed ^ 0x5A5A5A5A)

    def read(self, ber: float = 0.0) -> bytes:
        """Return a measurement. Each bit flips independently with probability ber."""
        if not 0.0 <= ber <= 1.0:
            raise ValueError("ber must be within [0, 1]")
        out = bytearray(self._reference)
        if ber > 0:
            for i in range(RAW_POOL_BITS):
                if self._noise_rng.random() < ber:
                    out[i // 8] ^= 1 << (i % 8)
        return bytes(out)


def _bits(data: bytes, n: int) -> list[int]:
    return [(data[i // 8] >> (i % 8)) & 1 for i in range(n)]


def _from_bits(bits: list[int]) -> bytes:
    out = bytearray((len(bits) + 7) // 8)
    for i, b in enumerate(bits):
        if b:
            out[i // 8] |= 1 << (i % 8)
    return bytes(out)


def repetition_encode(secret: bytes) -> bytes:
    sb = _bits(secret, SECRET_BITS)
    coded: list[int] = []
    for b in sb:
        coded.extend([b] * REPETITION)
    return _from_bits(coded)


def repetition_decode(coded_bytes: bytes) -> bytes:
    cb = _bits(coded_bytes, CODEWORD_BITS)
    out = []
    for i in range(SECRET_BITS):
        block = cb[i * REPETITION : (i + 1) * REPETITION]
        out.append(1 if sum(block) * 2 > REPETITION else 0)
    return _from_bits(out)


def von_neumann_select(raw: bytes) -> tuple[list[int], list[int]]:
    """Debias raw bits in pairs.

    Returns (kept_pair_indices, kept_bits). Pair j uses raw bits 2j and 2j+1.
    A pair is kept when the two bits differ; the kept bit is the first bit.
    For independent bits with P(1) = p, P(kept) = 2p(1-p) and the kept bit is
    1 with probability 1/2.
    """
    bits = _bits(raw, RAW_POOL_BITS)
    idx, out = [], []
    for j in range(RAW_POOL_BITS // 2):
        a, b = bits[2 * j], bits[2 * j + 1]
        if a != b:
            idx.append(j)
            out.append(a)
    return idx, out


def von_neumann_reproduce(noisy: bytes, selection: list[int]) -> list[int | None]:
    """Re-read the pairs chosen at enrollment. A pair that no longer differs is an erasure (None)."""
    bits = _bits(noisy, RAW_POOL_BITS)
    out: list[int | None] = []
    for j in selection:
        a, b = bits[2 * j], bits[2 * j + 1]
        out.append(a if a != b else None)
    return out


def selection_to_bitmap(selection: list[int]) -> bytes:
    bm = bytearray(RAW_POOL_BITS // 2 // 8)
    for j in selection:
        bm[j // 8] |= 1 << (j % 8)
    return bytes(bm)


def bitmap_to_selection(bm: bytes, limit: int = CODEWORD_BITS) -> list[int]:
    sel = []
    for j in range(RAW_POOL_BITS // 2):
        if (bm[j // 8] >> (j % 8)) & 1:
            sel.append(j)
    return sel[:limit] if limit else sel


def repetition_decode_with_erasures(observed: list[int | None]) -> tuple[bytes, float]:
    """Majority decode; erasures do not vote. Returns (secret, average margin).

    margin of a block = |votes for 1 - votes for 0| / votes cast (0 if no votes).
    """
    out = []
    margins = []
    for i in range(SECRET_BITS):
        block = observed[i * REPETITION : (i + 1) * REPETITION]
        votes = [b for b in block if b is not None]
        ones = sum(votes)
        zeros = len(votes) - ones
        out.append(1 if ones > zeros else 0)
        margins.append(abs(ones - zeros) / len(votes) if votes else 0.0)
    return _from_bits(out), sum(margins) / len(margins)


def derive_key(secret: bytes, salt: bytes) -> bytes:
    return hkdf(secret, salt, b"sasha-toth-shared-core/puf-root-key/v1", 32)


@dataclass
class EnrollmentRecord:
    device_id: str
    helper_data: bytes
    ecc_profile: str
    epoch: int
    salt: bytes
    selection_map: bytes = b""  # bitmap of raw-bit pairs kept by debiasing
    signature: bytes = b""

    def signed_payload(self) -> bytes:
        return canonical(
            {
                "type": RECORD_TYPE,
                "device_id": self.device_id,
                "helper_data": self.helper_data.hex(),
                "ecc_profile": self.ecc_profile,
                "epoch": self.epoch,
                "salt": self.salt.hex(),
                "selection_map": self.selection_map.hex(),
            }
        )


class EnrollmentAuthority:
    """Independent provisioning authority. Holds the ECDSA P-256 signing key.

    In a real deployment this key lives in an offline factory HSM; here it is a
    software key object. The authority also keeps the verifier-side copy of each
    derived key, mirroring a trusted enrollment database.
    """

    def __init__(self, signing_key):
        self._signing_key = signing_key
        self.public_key = p256_public_bytes(signing_key)
        self.verifier_keys: dict[str, bytes] = {}

    def enroll(self, device_id: str, puf: SimulatedSiliconPUF, epoch: int = 0) -> EnrollmentRecord:
        raw = puf.read(ber=0.0)
        idx, debiased = von_neumann_select(raw)
        if len(debiased) < CODEWORD_BITS:
            raise ReconstructionError("not enough debiased PUF bits for enrollment")
        selection = idx[:CODEWORD_BITS]
        reference = _from_bits(debiased[:CODEWORD_BITS])
        secret = random_bytes(SECRET_BITS // 8)
        salt = random_bytes(16)
        helper = xor(reference, repetition_encode(secret))
        key = derive_key(secret, salt)
        rec = EnrollmentRecord(
            device_id=device_id,
            helper_data=helper,
            ecc_profile=ECC_PROFILE,
            epoch=epoch,
            salt=salt,
            selection_map=selection_to_bitmap(selection),
        )
        rec.signature = p256_sign(self._signing_key, rec.signed_payload())
        self.verifier_keys[device_id] = key
        return rec


@dataclass
class ReconstructionStats:
    signature_checks: int = 0
    decode_attempts: int = 0
    last_margin: float = 0.0


class VolatileKey:
    """Holds a reconstructed key in a mutable buffer that can be wiped."""

    def __init__(self, key: bytes):
        self._buf = bytearray(key)

    @property
    def value(self) -> bytes:
        return bytes(self._buf)

    @property
    def wiped(self) -> bool:
        return all(b == 0 for b in self._buf)

    def wipe(self) -> None:
        zeroize(self._buf)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.wipe()
        return False


@dataclass
class CredentialSecureCore:
    """The part of a credential that reconstructs its key on demand.

    Non-volatile contents: signed enrollment record, ratchet state, epoch index.
    The trust anchor is the enrollment authority PUBLIC key (simulated OTP/ROM).
    """

    record: EnrollmentRecord
    puf: SimulatedSiliconPUF
    trust_anchor_pub: bytes
    stats: ReconstructionStats = field(default_factory=ReconstructionStats)

    def verify_enrollment_record(self) -> None:
        self.stats.signature_checks += 1
        rec = self.record
        if rec.ecc_profile != ECC_PROFILE:
            raise EnrollmentRecordError("unsupported ecc_profile")
        if not p256_verify(self.trust_anchor_pub, rec.signature, rec.signed_payload()):
            raise EnrollmentRecordError("enrollment record signature invalid")

    def reconstruct(self, ber: float = 0.0) -> VolatileKey:
        # Step 1: independent verification BEFORE any ECC decoding.
        self.verify_enrollment_record()
        # Step 2: sample noisy response, re-apply the signed selection map, decode.
        self.stats.decode_attempts += 1
        noisy = self.puf.read(ber=ber)
        selection = bitmap_to_selection(self.record.selection_map)
        if len(selection) != CODEWORD_BITS:
            raise ReconstructionError("selection map does not name enough pairs")
        reproduced = von_neumann_reproduce(noisy, selection)
        coded_bits = _bits(self.record.helper_data, CODEWORD_BITS)
        observed: list[int | None] = [
            None if b is None else (b ^ c) for b, c in zip(reproduced, coded_bits)
        ]
        secret, margin = repetition_decode_with_erasures(observed)
        self.stats.last_margin = margin
        if margin < MIN_MARGIN:
            # Decoder confidence too low: fail closed instead of emitting a wrong key.
            raise ReconstructionError("decoder margin below reliability threshold")
        secret_buf = bytearray(secret)
        key = derive_key(bytes(secret_buf), self.record.salt)
        zeroize(secret_buf)
        return VolatileKey(key)

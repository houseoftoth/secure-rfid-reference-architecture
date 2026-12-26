"""Simulated Hancke-Kuhn-style distance bounding (Appendix A.2).

SIMULATION ONLY. Round-trip times are arithmetic: propagation = 2*d/c plus a
configured processing delay, measurement jitter and any extra path delay. No
radio, clock or timestamp is involved, so nothing here demonstrates that a
1.5 m bound is achievable on real hardware. The 1.5 m figure remains a proposed
physical-layer target pending RF bench validation.
"""
from __future__ import annotations

import math
import random
from dataclasses import dataclass

from .crypto_utils import hkdf, random_bytes

C_M_PER_NS = 299_792_458 / 1e9  # ~0.2998 m/ns


@dataclass
class DBConfig:
    d_max_m: float = 1.5
    rounds: int = 64
    allowed_bit_errors: int = 2  # k-of-n: accept if >= rounds - allowed_bit_errors match
    t_proc_nom_ns: float = 20.0  # nominal calibrated processing delay
    t_proc_max_ns: float = 21.0  # worst-case honest processing delay used for the ceiling

    @property
    def rtt_ceiling_ns(self) -> float:
        return self.t_proc_max_ns + 2 * self.d_max_m / C_M_PER_NS


@dataclass
class ChannelModel:
    """Abstract test input describing the path between reader and credential."""

    distance_m: float = 0.5
    t_proc_ns: float = 20.0
    jitter_ns: float = 0.3  # uniform +/- jitter on each round measurement
    extra_path_delay_ns: float = 0.0  # e.g. delay added by an indirect path
    bit_error_rate: float = 0.0  # noisy fast-phase channel
    seed: int | None = None


@dataclass
class DBResult:
    passed: bool
    bits_matched: int
    rounds: int
    late_rounds: int
    max_rtt_ns: float
    estimated_distance_m: float
    reason: str


def derive_response_vectors(key: bytes, n_reader: bytes, n_tag: bytes, rounds: int) -> tuple[list[int], list[int]]:
    nbytes = (rounds + 7) // 8
    material = hkdf(key, n_reader + n_tag, b"sasha-toth-shared-core/distance-bounding/v1", 2 * nbytes)
    a, b = material[:nbytes], material[nbytes:]
    v0 = [(a[i // 8] >> (i % 8)) & 1 for i in range(rounds)]
    v1 = [(b[i // 8] >> (i % 8)) & 1 for i in range(rounds)]
    return v0, v1


def prover_response(v0: list[int], v1: list[int], i: int, challenge: int) -> int:
    return v1[i] if challenge else v0[i]


def run_distance_bounding(
    reader_key: bytes,
    tag_key: bytes | None,
    n_reader: bytes,
    n_tag: bytes,
    channel: ChannelModel,
    cfg: DBConfig | None = None,
    preset_responses: list[int] | None = None,
) -> DBResult:
    """Run n fast-phase rounds.

    tag_key=None with preset_responses lets a test replay previously captured
    response bits (abstract replay input), which will not match fresh vectors.
    """
    cfg = cfg or DBConfig()
    rng = random.Random(channel.seed)
    rv0, rv1 = derive_response_vectors(reader_key, n_reader, n_tag, cfg.rounds)
    if tag_key is not None:
        tv0, tv1 = derive_response_vectors(tag_key, n_reader, n_tag, cfg.rounds)
    matched = 0
    late = 0
    max_rtt = 0.0
    rtts = []
    for i in range(cfg.rounds):
        challenge = rng.getrandbits(1)
        if preset_responses is not None:
            resp = preset_responses[i]
        else:
            resp = prover_response(tv0, tv1, i, challenge)
            if channel.bit_error_rate and rng.random() < channel.bit_error_rate:
                resp ^= 1
        jitter = rng.uniform(-channel.jitter_ns, channel.jitter_ns)
        rtt = (
            channel.t_proc_ns
            + 2 * channel.distance_m / C_M_PER_NS
            + channel.extra_path_delay_ns
            + jitter
        )
        rtts.append(rtt)
        max_rtt = max(max_rtt, rtt)
        if rtt > cfg.rtt_ceiling_ns:
            late += 1
        expected = prover_response(rv0, rv1, i, challenge)
        if resp == expected:
            matched += 1
    rtts_sorted = sorted(rtts)
    median = rtts_sorted[len(rtts_sorted) // 2]
    est_d = max(0.0, C_M_PER_NS * (median - cfg.t_proc_nom_ns) / 2)
    if late:
        return DBResult(False, matched, cfg.rounds, late, max_rtt, est_d, "round_trip_time_exceeds_ceiling")
    if matched < cfg.rounds - cfg.allowed_bit_errors:
        return DBResult(False, matched, cfg.rounds, late, max_rtt, est_d, "response_bits_mismatch")
    return DBResult(True, matched, cfg.rounds, late, max_rtt, est_d, "proximity_verified")


def guess_success_probability_bound(rounds: int, allowed_errors: int) -> float:
    """Upper bound on random-guess success: P(Bin(n, 3/4) >= n - k)."""
    p = 0.0
    for m in range(rounds - allowed_errors, rounds + 1):
        p += math.comb(rounds, m) * (0.75 ** m) * (0.25 ** (rounds - m))
    return p

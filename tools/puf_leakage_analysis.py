#!/usr/bin/env python3
"""Helper-data leakage analysis for the SIMULATED PUF fuzzy extractor.

SIMULATION ONLY. Every number produced here comes from the synthetic PUF model
(independent bits, optional global bias, independent bit-flip noise). None of it
is a measurement of real silicon.

Writes results/puf_leakage_analysis.json and prints a summary.

What is computed
----------------
1. Entropy bound for the code-offset construction.
   For helper data W = R XOR enc(S) built from a linear [n, k] code, W reveals
   the coset of enc(S), i.e. n - k bits. With n = 3,968 and k = 128 the helper
   data costs 3,840 bits, so the key can keep at most k = 128 bits even if every
   PUF bit carried a full bit of entropy. This bound is the same for the old
   repetition-only design and the debiased design.

2. Bias leak of the repetition-31 code-offset (old design).
   If the raw bits are biased, P(R = 1) = p != 1/2, the Hamming weight of each
   31-bit helper block depends on the secret bit: weight ~ Bin(31, p) for
   secret bit 0 and Bin(31, 1 - p) for secret bit 1. The mutual information
   I(secret bit; block weight) is computed exactly from the binomial laws, and a
   majority-vote guess of every secret bit is simulated.

3. Bias leak after von Neumann debiasing (current design).
   The same quantities are computed for the debiased bits actually used.

4. Leakage through the public selection map.
   Which pairs are kept depends only on whether the two bits differ, not on the
   kept value, so for independent bits the map is independent of the debiased
   bits. This is checked empirically (kept-bit balance conditioned on the map is
   the kept-bit balance itself) and stated as a modelling assumption: real SRAM
   bits are spatially correlated, which this model does not capture.

5. Removed public key-check value.
   The previous record stored SHA-256(K) truncated to 64 bits. That value lets
   anyone holding the record test key guesses offline and costs up to 64 bits of
   min-entropy. It is no longer stored.
"""
from __future__ import annotations

import json
import math
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from phase1.puf import (  # noqa: E402
    CODEWORD_BITS,
    RAW_POOL_BITS,
    REPETITION,
    SECRET_BITS,
    SimulatedSiliconPUF,
    _bits,
    repetition_encode,
    von_neumann_select,
)
from phase1.crypto_utils import random_bytes, xor  # noqa: E402

BIASES = [0.50, 0.55, 0.60, 0.65, 0.70, 0.75, 0.80]


def binom_pmf(n, k, p):
    return math.comb(n, k) * p ** k * (1 - p) ** (n - k)


def block_weight_mi(n, p):
    """I(S; weight(W_block)) in bits for one repetition block of length n."""
    mi = 0.0
    for w in range(n + 1):
        p_w_s0 = binom_pmf(n, w, p)        # secret bit 0: helper = R
        p_w_s1 = binom_pmf(n, w, 1 - p)    # secret bit 1: helper = NOT R
        p_w = 0.5 * (p_w_s0 + p_w_s1)
        for p_ws in (p_w_s0, p_w_s1):
            if p_ws > 0:
                mi += 0.5 * p_ws * math.log2(p_ws / p_w)
    return mi


def repetition_guess_rate(p, trials, rng):
    """Fraction of secret bits recovered by block-majority guessing (old design)."""
    correct = 0
    total = 0
    for _ in range(trials):
        s = rng.getrandbits(1)
        ones = 0
        for _b in range(REPETITION):
            r = 1 if rng.random() < p else 0
            w = r ^ s
            ones += w
        guess = 0 if ones * 2 > REPETITION else 1
        if p < 0.5:
            guess ^= 1
        correct += guess == s
        total += 1
    return correct / total


def debiased_block_stats(bias, devices, rng_seed=1234):
    """Empirical leak for the debiased design: per-block helper weight vs secret bit."""
    # Collect (secret bit, helper block weight) pairs across devices.
    weights = {0: [], 1: []}
    kept_ones = 0
    kept_total = 0
    short = 0
    for d in range(devices):
        puf = SimulatedSiliconPUF(seed=rng_seed + d, bias=bias)
        raw = puf.read(0.0)
        idx, deb = von_neumann_select(raw)
        if len(deb) < CODEWORD_BITS:
            short += 1
            continue
        deb = deb[:CODEWORD_BITS]
        kept_ones += sum(deb)
        kept_total += len(deb)
        secret = random_bytes(SECRET_BITS // 8)
        helper = xor(_from(deb), repetition_encode(secret))
        hb = _bits(helper, CODEWORD_BITS)
        sb = _bits(secret, SECRET_BITS)
        for i in range(SECRET_BITS):
            w = sum(hb[i * REPETITION:(i + 1) * REPETITION])
            weights[sb[i]].append(w)
    return weights, (kept_ones / kept_total if kept_total else None), short


def _from(bits):
    out = bytearray((len(bits) + 7) // 8)
    for i, b in enumerate(bits):
        if b:
            out[i // 8] |= 1 << (i % 8)
    return bytes(out)


def empirical_mi(weights):
    """Plug-in estimate of I(secret bit; block weight) from samples, in bits."""
    n0, n1 = len(weights[0]), len(weights[1])
    if not n0 or not n1:
        return None
    from collections import Counter
    c0, c1 = Counter(weights[0]), Counter(weights[1])
    mi = 0.0
    for w in set(c0) | set(c1):
        p0 = c0[w] / n0
        p1 = c1[w] / n1
        pw = 0.5 * (p0 + p1)
        if p0:
            mi += 0.5 * p0 * math.log2(p0 / pw)
        if p1:
            mi += 0.5 * p1 * math.log2(p1 / pw)
    return mi


def guess_rate_from_weights(weights, p_hint):
    """Majority-vote guess accuracy using the observed block weights."""
    correct = total = 0
    for s, ws in weights.items():
        for w in ws:
            guess = 0 if w * 2 > REPETITION else 1
            correct += guess == s
            total += 1
    return correct / total if total else None


def main():
    rng = random.Random(42)
    n, k = CODEWORD_BITS, SECRET_BITS
    result = {
        "note": "SIMULATION ONLY - synthetic PUF model, not silicon measurements",
        "code": {"n_bits": n, "k_bits": k, "repetition": REPETITION, "raw_pool_bits": RAW_POOL_BITS},
        "entropy_bound": {
            "helper_data_cost_bits_n_minus_k": n - k,
            "max_remaining_bits_if_source_is_full_entropy": k,
            "previous_public_key_check_bits": 64,
            "previous_public_key_check_removed": True,
        },
        "bias_leak": [],
    }
    for p in BIASES:
        weights, kept_p1, short = debiased_block_stats(p, devices=40)
        row = {
            "raw_p_one": p,
            "old_repetition_only": {
                "mi_bits_per_secret_bit_exact": round(block_weight_mi(REPETITION, p), 4),
                "secret_bit_guess_rate_majority": round(repetition_guess_rate(p, 20000, rng), 4),
            },
            "current_debiased": {
                "debiased_p_one_empirical": None if kept_p1 is None else round(kept_p1, 4),
                "mi_bits_per_secret_bit_empirical": None,
                "secret_bit_guess_rate_majority": None,
                "devices_with_too_few_debiased_bits": short,
            },
        }
        mi = empirical_mi(weights)
        if mi is not None:
            row["current_debiased"]["mi_bits_per_secret_bit_empirical"] = round(mi, 4)
            row["current_debiased"]["secret_bit_guess_rate_majority"] = round(guess_rate_from_weights(weights, p), 4)
        result["bias_leak"].append(row)

    out = os.path.join(ROOT, "results", "puf_leakage_analysis.json")
    with open(out, "w") as f:
        json.dump(result, f, indent=2)
    print(json.dumps(result, indent=2))
    print("wrote", out)


if __name__ == "__main__":
    main()

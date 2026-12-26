#!/usr/bin/env python3
"""Run the Phase-1 SIMULATION end to end and write results/scenario_results.json.

SIMULATION ONLY. All inputs are abstract test values.
"""
import dataclasses
import json
import os
import platform
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phase1 import airgap_attestor as ag
from phase1.credentials import LocalVerifier, VerifierRecord, make_credential
from phase1.crypto_utils import p256_generate, p256_public_bytes, p256_sign, random_bytes
from phase1.distance_bounding import ChannelModel
from phase1.osdp_bridge import BridgeReaderPD, ControlPanel, establish_secure_channel
from phase1.puf import EnrollmentAuthority

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
results = []


def record(scenario, expected, decision_granted, detail):
    actual = "GRANT/RELEASE" if decision_granted else "DENY"
    results.append({
        "scenario": scenario,
        "expected": expected,
        "actual": actual,
        "detail": detail,
        "as_expected": actual == expected,
    })


def main():
    authority = EnrollmentAuthority(p256_generate())

    # ---- SKU 2 badge + OSDP bridge
    badge, key, s0 = make_credential(authority, "SKU2-0001", "SKU2", "GovWorker badge", seed=101)
    verifier = LocalVerifier()
    verifier.register(VerifierRecord("SKU2-0001", "SKU2", key, s0, credential_bits="04 1A 2B 3C"))
    scbk = random_bytes(16)
    cp, pd = ControlPanel(scbk), BridgeReaderPD(scbk, verifier)
    establish_secure_channel(cp, pd)

    d, frames = pd.badge_tap(badge, ber=0.08)
    raw = [cp.receive(f) for f in frames if f.name == "osdp_RAW"]
    record("SKU 2 normal tap at 0.5 m (simulated PUF noise 8%)", "GRANT/RELEASE", d.granted,
           f"{d.reason}; osdp_RAW forwarded={'yes' if raw else 'no'}; est. distance {d.db.estimated_distance_m:.2f} m")

    pids = []
    for _ in range(3):
        dd = verifier.authenticate(badge)
        pids.append(dd.transcript.pseudonym.hex())
    record("Rotating privacy identifiers across 3 sessions", "GRANT/RELEASE", len(set(pids)) == 3,
           "pseudonyms: " + ", ".join(p[:12] + "..." for p in pids))

    captured = verifier.authenticate(badge).transcript
    d = verifier.authenticate(badge, replay=captured)
    record("Replay of a captured earlier session", "DENY", d.granted, d.reason)

    d, frames = pd.badge_tap(badge, channel=ChannelModel(distance_m=3.0))
    record("SKU 2 tap at 3.0 m (outside 1.5 m target)", "DENY", d.granted,
           f"{d.reason}; osdp_RAW forwarded={any(f.name == 'osdp_RAW' for f in frames)}")

    d = verifier.authenticate(badge, interrupt_before_confirm=True)
    d2 = verifier.authenticate(badge)
    record("Interrupted tap, then resynchronisation on next tap", "GRANT/RELEASE", d2.granted,
           f"resync flag={d2.resynchronised}; {d2.reason}")

    saved = badge.core.record
    badge.core.record = dataclasses.replace(saved, helper_data=bytes([saved.helper_data[0] ^ 1]) + saved.helper_data[1:])
    d = verifier.authenticate(badge)
    record("Tampered PUF helper data", "DENY", d.granted, d.reason)
    badge.core.record = saved

    verifier.revoke("SKU2-0001")
    d, frames = pd.badge_tap(badge)
    record("Revoked SKU 2 credential", "DENY", d.granted,
           f"{d.reason}; osdp_RAW forwarded={any(f.name == 'osdp_RAW' for f in frames)}")

    # ---- SKU 7 token + SKU 8 attestor
    tok, key7, s7 = make_credential(authority, "SKU7-0001", "SKU7", "LocalCore token", seed=202, pin="246810")
    v8 = LocalVerifier()
    v8.register(VerifierRecord("SKU7-0001", "SKU7", key7, s7, pin_hash=tok.pin_hash))
    publisher, a1, a2, rev_auth, receipt_key = (p256_generate() for _ in range(5))
    platform_ok = {"uefi": b"uefi-image-v1", "bootloader": b"bootloader-v1", "kernel": b"kernel-v1"}
    policy = ag.PlatformPolicy(1, ag.measure_platform(platform_ok), {"local-llm": 3})
    policy.signatures = {"a1": p256_sign(a1, policy.payload()), "a2": p256_sign(a2, policy.payload())}
    rl = ag.RevocationList(1, [], [])
    rl.signature = p256_sign(rev_auth, rl.payload())
    node = ag.AirGapNodeAttestor(v8, p256_public_bytes(publisher),
                                 {"a1": p256_public_bytes(a1), "a2": p256_public_bytes(a2)}, 2,
                                 policy, rl, p256_public_bytes(rev_auth), receipt_key)
    weights = os.urandom(50000)
    manifest = ag.sign_model("local-llm", 3, weights, publisher)

    r = node.request_release(tok, "246810", platform_ok, weights, manifest)
    record("SKU 8 normal release (platform OK, signed model v3, SKU 7 + PIN)", "GRANT/RELEASE", r["released"],
           "released" if r["released"] else "; ".join(r["reasons"]))

    bad = bytearray(weights)
    bad[4242] ^= 0xFF
    r = node.request_release(tok, "246810", platform_ok, bytes(bad), manifest)
    record("Tampered model weights", "DENY", r["released"], "; ".join(r["reasons"]))

    old_w = os.urandom(50000)
    old = ag.sign_model("local-llm", 2, old_w, publisher)
    r = node.request_release(tok, "246810", platform_ok, old_w, old)
    record("Rollback to older, validly signed model v2 (minimum v3)", "DENY", r["released"], "; ".join(r["reasons"]))

    r = node.request_release(tok, "246810", dict(platform_ok, kernel=b"kernel-modified"), weights, manifest)
    record("Modified kernel measurement", "DENY", r["released"], "; ".join(r["reasons"]))

    r = node.request_release(tok, "000000", platform_ok, weights, manifest)
    record("Wrong operator PIN", "DENY", r["released"], "; ".join(r["reasons"]))

    r = node.request_release(tok, "246810", platform_ok, weights, manifest, channel=ChannelModel(distance_m=4.0))
    record("Operator token 4.0 m from SKU 8 panel", "DENY", r["released"], "; ".join(r["reasons"]))

    chain_ok = ag.verify_receipt_chain(node.log, node.receipt_pub)
    out = {
        "notice": "SIMULATION ONLY - protocol-logic model, not hardware validation.",
        "python": platform.python_version(),
        "scenarios": results,
        "all_as_expected": all(x["as_expected"] for x in results),
        "attestation_receipt_chain_valid": chain_ok,
        "attestation_receipts": len(node.log),
    }
    os.makedirs(os.path.join(ROOT, "results"), exist_ok=True)
    with open(os.path.join(ROOT, "results", "scenario_results.json"), "w") as f:
        json.dump(out, f, indent=2)
    for x in results:
        print(f"{'OK ' if x['as_expected'] else 'BAD'} | {x['scenario']} | expected {x['expected']} | got {x['actual']} | {x['detail']}")
    print("receipt chain valid:", chain_ok)
    return 0 if out["all_as_expected"] else 1


if __name__ == "__main__":
    sys.exit(main())

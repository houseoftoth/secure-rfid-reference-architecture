"""Automated tests for the Phase-1 SIMULATION.

Run from the repository root:  python3 -m unittest discover -s tests -v
Every test exercises simulated protocol logic only; none is a hardware test.
"""
import copy
import dataclasses
import os
import unittest

from phase1 import airgap_attestor as ag
from phase1.credentials import (
    LocalVerifier,
    SimulatedCredential,
    VerifierRecord,
    make_credential,
    pseudonym,
)
from phase1.crypto_utils import p256_generate, p256_public_bytes, p256_sign, random_bytes
from phase1.distance_bounding import ChannelModel, DBConfig, guess_success_probability_bound
from phase1.osdp_bridge import (
    INSTALL_MODE_SCBK_D,
    BridgeReaderPD,
    ControlPanel,
    Frame,
    SecureChannelError,
    establish_secure_channel,
)
from phase1.puf import (
    EnrollmentAuthority,
    EnrollmentRecordError,
    ReconstructionError,
    SimulatedSiliconPUF,
    CredentialSecureCore,
)


def fresh_authority():
    return EnrollmentAuthority(p256_generate())


class PUFTests(unittest.TestCase):
    def test_enrollment_and_reconstruction_under_noise(self):
        auth = fresh_authority()
        for ber in (0.0, 0.02, 0.05, 0.10, 0.15):
            ok = 0
            trials = 100
            for i in range(trials):
                puf = SimulatedSiliconPUF(seed=1000 + i)
                rec = auth.enroll(f"D{i}", puf)
                core = CredentialSecureCore(rec, puf, auth.public_key)
                try:
                    with core.reconstruct(ber=ber) as vk:
                        ok += vk.value == auth.verifier_keys[f"D{i}"]
                except ReconstructionError:
                    pass
            self.assertEqual(ok, trials, f"reconstruction failed at simulated BER {ber}")

    def test_excessive_noise_fails_closed(self):
        auth = fresh_authority()
        puf = SimulatedSiliconPUF(seed=5)
        core = CredentialSecureCore(auth.enroll("D", puf), puf, auth.public_key)
        with self.assertRaises(ReconstructionError):
            core.reconstruct(ber=0.45)

    def test_key_is_wiped_after_use(self):
        auth = fresh_authority()
        puf = SimulatedSiliconPUF(seed=6)
        core = CredentialSecureCore(auth.enroll("D", puf), puf, auth.public_key)
        vk = core.reconstruct()
        self.assertFalse(vk.wiped)
        vk.wipe()
        self.assertTrue(vk.wiped)

    def test_tampered_helper_data_rejected_before_decoding(self):
        auth = fresh_authority()
        puf = SimulatedSiliconPUF(seed=7)
        rec = auth.enroll("D", puf)
        bad = dataclasses.replace(rec, helper_data=bytes([rec.helper_data[0] ^ 0x01]) + rec.helper_data[1:])
        core = CredentialSecureCore(bad, puf, auth.public_key)
        with self.assertRaises(EnrollmentRecordError):
            core.reconstruct()
        self.assertEqual(core.stats.decode_attempts, 0)

    def test_tampered_record_fields_and_signature_rejected(self):
        auth = fresh_authority()
        puf = SimulatedSiliconPUF(seed=8)
        rec = auth.enroll("D", puf)
        for bad in (
            dataclasses.replace(rec, device_id="OTHER"),
            dataclasses.replace(rec, epoch=rec.epoch + 1),
            dataclasses.replace(rec, salt=bytes(16)),
            dataclasses.replace(rec, signature=bytes([rec.signature[0] ^ 0x80]) + rec.signature[1:]),
        ):
            core = CredentialSecureCore(bad, puf, auth.public_key)
            with self.assertRaises(EnrollmentRecordError):
                core.reconstruct()
            self.assertEqual(core.stats.decode_attempts, 0)

    def test_record_signed_by_other_authority_rejected(self):
        auth, rogue = fresh_authority(), fresh_authority()
        puf = SimulatedSiliconPUF(seed=9)
        rec = rogue.enroll("D", puf)
        core = CredentialSecureCore(rec, puf, auth.public_key)
        with self.assertRaises(EnrollmentRecordError):
            core.reconstruct()

    def test_different_silicon_cannot_reconstruct(self):
        auth = fresh_authority()
        puf_a, puf_b = SimulatedSiliconPUF(seed=10), SimulatedSiliconPUF(seed=11)
        rec = auth.enroll("A", puf_a)
        core = CredentialSecureCore(rec, puf_b, auth.public_key)
        with self.assertRaises(ReconstructionError):
            core.reconstruct()

    def test_credential_nvm_holds_no_key(self):
        auth = fresh_authority()
        cred, key, _ = make_credential(auth, "SKU2-1", "SKU2", "badge", seed=12)
        stored = cred.core.record.helper_data + cred.core.record.signature + cred.state
        self.assertNotIn(key, stored)


class CredentialMixin:
    def setUp(self):
        self.auth = fresh_authority()
        self.v = LocalVerifier()
        self.cred, key, s0 = make_credential(self.auth, "SKU2-0001", "SKU2", "badge", seed=21)
        self.v.register(VerifierRecord("SKU2-0001", "SKU2", key, s0, credential_bits="A1B2C3"))
        self.key = key


class AuthenticationTests(CredentialMixin, unittest.TestCase):
    def test_normal_mutual_authentication_grants_access(self):
        d = self.v.authenticate(self.cred)
        self.assertTrue(d.granted, d.reason)
        self.assertEqual(d.credential_bits, "A1B2C3")
        self.assertTrue(d.db.passed)
        self.assertEqual(self.cred.epoch, 1)

    def test_noisy_puf_read_still_authenticates(self):
        d = self.v.authenticate(self.cred, ber=0.12)
        self.assertTrue(d.granted, d.reason)

    def test_tampered_helper_data_denies_access(self):
        r = self.cred.core.record
        self.cred.core.record = dataclasses.replace(r, helper_data=r.helper_data[:-1] + bytes([r.helper_data[-1] ^ 0x10]))
        d = self.v.authenticate(self.cred)
        self.assertFalse(d.granted)
        self.assertTrue(d.reason.startswith("credential_reconstruction_failed"))

    def test_rotating_privacy_identifiers(self):
        pids = []
        for _ in range(6):
            d = self.v.authenticate(self.cred)
            self.assertTrue(d.granted, d.reason)
            pids.append(d.transcript.pseudonym)
        self.assertEqual(len(set(pids)), len(pids), "pseudonym repeated across sessions")

    def test_replay_of_captured_session_rejected(self):
        first = self.v.authenticate(self.cred)
        self.assertTrue(first.granted)
        captured = first.transcript
        again = self.v.authenticate(self.cred, replay=captured)
        self.assertFalse(again.granted)
        self.assertIn(again.reason, ("unknown_or_expired_pseudonym", "tag_authentication_failed"))

    def test_replay_of_pseudonym_within_backward_window_rejected(self):
        first = self.v.authenticate(self.cred)
        # The old pseudonym is still inside the backward window, but a replayed
        # MAC was computed for an old verifier nonce.
        again = self.v.authenticate(self.cred, replay=first.transcript)
        self.assertFalse(again.granted)
        self.assertEqual(again.reason, "tag_authentication_failed")
        # legitimate credential still works afterwards
        self.assertTrue(self.v.authenticate(self.cred).granted)

    def test_out_of_range_rejected(self):
        for dist in (2.0, 3.0, 10.0):
            d = self.v.authenticate(self.cred, channel=ChannelModel(distance_m=dist))
            self.assertFalse(d.granted, f"{dist} m accepted")
            self.assertEqual(d.reason, "distance_bounding_failed:round_trip_time_exceeds_ceiling")
        self.assertTrue(self.v.authenticate(self.cred).granted)

    def test_within_range_accepted(self):
        for dist in (0.1, 0.5, 1.0, 1.45):
            d = self.v.authenticate(self.cred, channel=ChannelModel(distance_m=dist, seed=int(dist * 100)))
            self.assertTrue(d.granted, f"{dist} m rejected: {d.reason}")

    def test_indirect_path_delay_rejected(self):
        d = self.v.authenticate(self.cred, channel=ChannelModel(distance_m=0.3, extra_path_delay_ns=150))
        self.assertFalse(d.granted)
        self.assertEqual(d.reason, "distance_bounding_failed:round_trip_time_exceeds_ceiling")

    def test_wrong_distance_bounding_responses_rejected(self):
        from phase1.distance_bounding import run_distance_bounding
        # Responses computed under a different key must not satisfy the verifier.
        res = run_distance_bounding(self.key, random_bytes(32), b"r" * 16, b"t" * 16, ChannelModel(distance_m=0.3))
        self.assertFalse(res.passed)
        self.assertEqual(res.reason, "response_bits_mismatch")
        ok = run_distance_bounding(self.key, self.key, b"r" * 16, b"t" * 16, ChannelModel(distance_m=0.3))
        self.assertTrue(ok.passed)

    def test_noisy_fast_phase_channel_tolerated_within_threshold(self):
        from phase1.distance_bounding import run_distance_bounding
        res = run_distance_bounding(self.key, self.key, b"r" * 16, b"t" * 16,
                                    ChannelModel(distance_m=0.5, bit_error_rate=0.01, seed=4))
        self.assertTrue(res.passed, res)

    def test_revoked_credential_rejected(self):
        self.assertTrue(self.v.authenticate(self.cred).granted)
        self.v.revoke("SKU2-0001")
        d = self.v.authenticate(self.cred)
        self.assertFalse(d.granted)
        self.assertEqual(d.reason, "credential_revoked")

    def test_resynchronisation_after_interrupted_tap(self):
        d = self.v.authenticate(self.cred, interrupt_before_confirm=True)
        self.assertTrue(d.granted)
        self.assertEqual(self.cred.epoch, 0)
        self.assertEqual(self.v.records["SKU2-0001"].server_epoch, 1)
        d2 = self.v.authenticate(self.cred)
        self.assertTrue(d2.granted, d2.reason)
        self.assertTrue(d2.resynchronised)
        self.assertEqual(self.cred.epoch, 1)
        self.assertTrue(self.v.authenticate(self.cred).granted)

    def test_resynchronisation_when_verifier_missed_updates(self):
        # Credential advanced while verifier stayed behind (e.g. verifier state restore).
        for _ in range(3):
            self.v.authenticate(self.cred, interrupt_before_confirm=False)
        self.v.records["SKU2-0001"].server_epoch = 0
        # server epoch behind tag by 3 -> within ahead window of 8
        d = self.v.authenticate(self.cred)
        self.assertTrue(d.granted, d.reason)
        self.assertTrue(d.resynchronised)

    def test_unknown_credential_rejected(self):
        stranger, _, _ = make_credential(self.auth, "SKU2-9999", "SKU2", "stranger", seed=23)
        d = self.v.authenticate(stranger)
        self.assertFalse(d.granted)
        self.assertEqual(d.reason, "unknown_or_expired_pseudonym")

    def test_purpose_restriction(self):
        self.v.records["SKU2-0001"].allowed_purposes = ("door",)
        d = self.v.authenticate(self.cred, purpose="ai-release")
        self.assertFalse(d.granted)
        self.assertEqual(d.reason, "purpose_not_permitted")


class DistanceBoundingUnitTests(unittest.TestCase):
    def test_guess_probability_bound(self):
        self.assertLess(guess_success_probability_bound(64, 0), 1e-7)
        self.assertLess(guess_success_probability_bound(64, 2), 1e-5)

    def test_ceiling_matches_1_5m_target(self):
        cfg = DBConfig()
        self.assertAlmostEqual(cfg.d_max_m, 1.5)
        self.assertAlmostEqual(cfg.rtt_ceiling_ns - cfg.t_proc_max_ns, 10.007, places=2)


class OSDPBridgeTests(CredentialMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.scbk = random_bytes(16)
        self.cp = ControlPanel(self.scbk)
        self.pd = BridgeReaderPD(self.scbk, self.v)
        establish_secure_channel(self.cp, self.pd)

    def test_secure_channel_established(self):
        self.assertTrue(self.cp.established and self.pd.established)

    def test_granted_tap_forwards_credential_bits(self):
        d, frames = self.pd.badge_tap(self.cred)
        self.assertTrue(d.granted, d.reason)
        names = [f.name for f in frames]
        self.assertIn("osdp_RAW", names)
        raw = [f for f in frames if f.name == "osdp_RAW"][0]
        self.assertEqual(self.cp.receive(raw), b"A1B2C3")

    def test_denied_tap_fails_closed_without_raw(self):
        for kw in (
            {"channel": ChannelModel(distance_m=5.0)},
            {"tamper_loop_broken": True},
        ):
            d, frames = self.pd.badge_tap(self.cred, **kw)
            self.assertFalse(d.granted)
            self.assertNotIn("osdp_RAW", [f.name for f in frames])
            for f in frames:
                self.cp.receive(f)
        self.assertEqual(len(self.pd.alarms), 2)

    def test_revoked_tap_fails_closed(self):
        self.v.revoke("SKU2-0001")
        d, frames = self.pd.badge_tap(self.cred)
        self.assertFalse(d.granted)
        self.assertNotIn("osdp_RAW", [f.name for f in frames])

    def test_modified_frame_detected_and_channel_dropped(self):
        d, frames = self.pd.badge_tap(self.cred)
        raw = [f for f in frames if f.name == "osdp_RAW"][0]
        bad = Frame(raw.name, bytes([raw.payload[0] ^ 1]) + raw.payload[1:], raw.mac, True)
        with self.assertRaises(SecureChannelError):
            self.cp.receive(bad)
        self.assertFalse(self.cp.established)

    def test_plaintext_frame_rejected_when_secure(self):
        with self.assertRaises(SecureChannelError):
            self.cp.receive(Frame("osdp_RAW", b"A1B2C3"))

    def test_wrong_scbk_cannot_establish(self):
        with self.assertRaises(SecureChannelError):
            establish_secure_channel(ControlPanel(random_bytes(16)), BridgeReaderPD(self.scbk, self.v))

    def test_install_mode_default_key_refused(self):
        with self.assertRaises(SecureChannelError):
            BridgeReaderPD(INSTALL_MODE_SCBK_D, self.v)


class AirGapGateTests(unittest.TestCase):
    def setUp(self):
        self.auth = fresh_authority()
        self.v = LocalVerifier()
        self.tok, key, s0 = make_credential(self.auth, "SKU7-0001", "SKU7", "token", seed=31, pin="246810")
        self.v.register(VerifierRecord("SKU7-0001", "SKU7", key, s0, pin_hash=self.tok.pin_hash))
        self.publisher = p256_generate()
        self.a1, self.a2, self.a3 = p256_generate(), p256_generate(), p256_generate()
        self.rev_auth = p256_generate()
        self.receipt_key = p256_generate()
        self.platform = {"uefi": b"uefi-image-v1", "bootloader": b"bootloader-v1", "kernel": b"kernel-v1"}
        self.policy = self.signed_policy(1, self.platform, {"local-llm": 3})
        self.rl = self.signed_revocation(1, [], [])
        self.node = ag.AirGapNodeAttestor(
            self.v,
            p256_public_bytes(self.publisher),
            {n: p256_public_bytes(k) for n, k in (("a1", self.a1), ("a2", self.a2), ("a3", self.a3))},
            2,
            self.policy,
            self.rl,
            p256_public_bytes(self.rev_auth),
            self.receipt_key,
        )
        self.weights = os.urandom(20000)
        self.manifest = ag.sign_model("local-llm", 3, self.weights, self.publisher)

    def signed_policy(self, epoch, platform, mins, signers=("a1", "a2")):
        pol = ag.PlatformPolicy(epoch, ag.measure_platform(platform), mins)
        keys = {"a1": self.a1, "a2": self.a2, "a3": self.a3}
        for s in signers:
            pol.signatures[s] = p256_sign(keys[s], pol.payload())
        return pol

    def signed_revocation(self, epoch, models, creds):
        rl = ag.RevocationList(epoch, models, creds)
        rl.signature = p256_sign(self.rev_auth, rl.payload())
        return rl

    def release(self, **kw):
        args = dict(operator=self.tok, pin="246810", platform_components=self.platform,
                    weights=self.weights, manifest=self.manifest)
        args.update(kw)
        return self.node.request_release(**args)

    def test_normal_release(self):
        r = self.release()
        self.assertTrue(r["released"], r["reasons"])
        self.assertIsNotNone(r["release_token"])
        self.assertEqual(r["receipt"]["decision"], "RELEASE")

    def test_tampered_model_rejected(self):
        bad = bytearray(self.weights)
        bad[1234] ^= 0x01
        r = self.release(weights=bytes(bad))
        self.assertFalse(r["released"])
        self.assertIn("model_weights_digest_mismatch", r["reasons"])
        self.assertIsNone(r["release_token"])

    def test_model_signed_by_untrusted_publisher_rejected(self):
        rogue = ag.sign_model("local-llm", 3, self.weights, p256_generate())
        r = self.release(manifest=rogue)
        self.assertFalse(r["released"])
        self.assertIn("model_manifest_signature_invalid", r["reasons"])

    def test_manifest_version_tamper_rejected(self):
        m = copy.copy(self.manifest)
        m.version = 4
        r = self.release(manifest=m)
        self.assertFalse(r["released"])
        self.assertIn("model_manifest_signature_invalid", r["reasons"])

    def test_model_rollback_rejected(self):
        old_weights = os.urandom(20000)
        old = ag.sign_model("local-llm", 2, old_weights, self.publisher)  # validly signed, older
        r = self.release(weights=old_weights, manifest=old)
        self.assertFalse(r["released"])
        self.assertIn("model_rollback_below_minimum_version", r["reasons"])

    def test_platform_measurement_mismatch_rejected(self):
        r = self.release(platform_components=dict(self.platform, bootloader=b"bootloader-modified"))
        self.assertFalse(r["released"])
        self.assertIn("platform_measurement_mismatch:bootloader", r["reasons"])

    def test_policy_rollback_rejected(self):
        old_policy = self.signed_policy(0, self.platform, {"local-llm": 1})
        self.assertEqual(self.node.load_policy(old_policy), "policy_rollback_below_monotonic_counter")
        self.assertTrue(self.release()["released"])

    def test_policy_without_quorum_rejected(self):
        p = self.signed_policy(2, self.platform, {"local-llm": 3}, signers=("a1",))
        self.assertEqual(self.node.load_policy(p), "policy_quorum_not_met")

    def test_quorum_policy_update_accepted(self):
        new_platform = dict(self.platform, kernel=b"kernel-v2-patched")
        p = self.signed_policy(2, new_platform, {"local-llm": 3}, signers=("a2", "a3"))
        self.assertEqual(self.node.load_policy(p), "ok")
        self.assertTrue(self.release(platform_components=new_platform)["released"])
        self.assertFalse(self.release()["released"])  # old kernel no longer pinned

    def test_revoked_model_rejected(self):
        self.assertEqual(self.node.load_revocation(self.signed_revocation(2, [["local-llm", 3]], [])), "ok")
        r = self.release()
        self.assertFalse(r["released"])
        self.assertIn("model_revoked", r["reasons"])

    def test_unsigned_revocation_list_rejected(self):
        rl = ag.RevocationList(3, [], [])
        rl.signature = p256_sign(p256_generate(), rl.payload())
        self.assertEqual(self.node.load_revocation(rl), "revocation_list_signature_invalid")

    def test_revoked_operator_rejected(self):
        self.assertEqual(self.node.load_revocation(self.signed_revocation(2, [], ["SKU7-0001"])), "ok")
        r = self.release()
        self.assertFalse(r["released"])
        self.assertTrue(any("credential_revoked" in x for x in r["reasons"]))

    def test_wrong_pin_rejected(self):
        r = self.release(pin="111111")
        self.assertFalse(r["released"])
        self.assertTrue(any(x.startswith("operator_authentication_failed") for x in r["reasons"]))

    def test_operator_out_of_range_rejected(self):
        r = self.release(channel=ChannelModel(distance_m=4.0))
        self.assertFalse(r["released"])
        self.assertIn("operator_authentication_failed:distance_bounding_failed:round_trip_time_exceeds_ceiling", r["reasons"])

    def test_receipt_log_chain_verifies_and_detects_edit(self):
        self.release()
        self.release(pin="000000")
        self.assertTrue(ag.verify_receipt_chain(self.node.log, self.node.receipt_pub))
        edited = copy.deepcopy(self.node.log)
        edited[1]["decision"] = "RELEASE"
        self.assertFalse(ag.verify_receipt_chain(edited, self.node.receipt_pub))


if __name__ == "__main__":
    unittest.main()

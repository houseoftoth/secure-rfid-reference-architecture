"""SKU 8 AirGap Node Attestor: simulated local-AI release gate (Appendix A.4).

SIMULATION ONLY. No model is executed, no storage is decrypted, and no network
or cloud service is contacted. "Model weights" are arbitrary local test bytes.

Gate (all must pass, otherwise no key release):
  1. Platform integrity: SHA-384 measurements of UEFI, bootloader and kernel
     match the pinned policy, and the policy is signed by a quorum of
     administrators and is not below the hardware monotonic counter.
  2. Model provenance: detached ECDSA P-256 signature over a manifest containing the
     SHA-256 Merkle root of the weight chunks; every chunk is re-hashed.
     Model version must be >= the minimum accepted version (anti-rollback),
     and the model must not be on the signed revocation list.
  3. Operator presence: a SKU 7 LocalCore token (or SKU 2 badge) authenticates
     to the front-panel reader with PIN and passes distance bounding.
  4. Release: an ephemeral release token is produced in memory and a signed
     attestation receipt is appended to a local hash-chained log.

A valid signature proves provenance and integrity only. It says nothing about
model behaviour, and token presence is not proof of uncoerced human intent.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from .credentials import AccessDecision, LocalVerifier, SimulatedCredential
from .crypto_utils import p256_sign, canonical, ct_equal, p256_public_bytes, p256_verify, random_bytes, sha256, sha384
from .distance_bounding import ChannelModel

CHUNK = 4096
PLATFORM_COMPONENTS = ("uefi", "bootloader", "kernel")


def merkle_root(data: bytes) -> tuple[bytes, int]:
    chunks = [data[i : i + CHUNK] for i in range(0, len(data), CHUNK)] or [b""]
    level = [sha256(b"\x00" + c) for c in chunks]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [sha256(b"\x01" + level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0], len(chunks)


@dataclass
class ModelManifest:
    model_id: str
    version: int
    merkle_root: bytes
    size: int
    signer_id: str = "model-publisher"
    signature: bytes = b""

    def payload(self) -> bytes:
        return canonical(
            {
                "type": "model-manifest-v1",
                "model_id": self.model_id,
                "version": self.version,
                "merkle_root": self.merkle_root.hex(),
                "size": self.size,
                "signer_id": self.signer_id,
            }
        )


def sign_model(model_id: str, version: int, weights: bytes, publisher_key) -> ModelManifest:
    root, _ = merkle_root(weights)
    m = ModelManifest(model_id, version, root, len(weights))
    m.signature = p256_sign(publisher_key, m.payload())
    return m


@dataclass
class PlatformPolicy:
    epoch: int
    golden: dict  # component -> sha384 hex
    min_model_versions: dict  # model_id -> int
    signatures: dict = field(default_factory=dict)  # admin_id -> signature

    def payload(self) -> bytes:
        return canonical(
            {
                "type": "platform-policy-v1",
                "epoch": self.epoch,
                "golden": self.golden,
                "min_model_versions": self.min_model_versions,
            }
        )


@dataclass
class RevocationList:
    epoch: int
    revoked_models: list  # list of [model_id, version]
    revoked_credentials: list
    signature: bytes = b""

    def payload(self) -> bytes:
        return canonical(
            {
                "type": "revocation-list-v1",
                "epoch": self.epoch,
                "revoked_models": self.revoked_models,
                "revoked_credentials": self.revoked_credentials,
            }
        )


def measure_platform(components: dict) -> dict:
    return {name: sha384(blob).hex() for name, blob in components.items()}


class MonotonicCounter:
    """Models a counter sealed in TPM NV / NVRAM that can only increase."""

    def __init__(self, value: int = 0):
        self._v = value

    @property
    def value(self) -> int:
        return self._v

    def advance_to(self, value: int) -> None:
        if value > self._v:
            self._v = value


class AirGapNodeAttestor:
    def __init__(
        self,
        verifier: LocalVerifier,
        model_publisher_pub: bytes,
        admin_pubs: dict,
        quorum: int,
        policy: PlatformPolicy,
        revocation: RevocationList,
        revocation_authority_pub: bytes,
        receipt_key,
        counter: MonotonicCounter | None = None,
    ):
        self.verifier = verifier
        self.model_publisher_pub = model_publisher_pub
        self.admin_pubs = admin_pubs
        self.quorum = quorum
        self.counter = counter or MonotonicCounter(0)
        self.revocation_authority_pub = revocation_authority_pub
        self.receipt_key = receipt_key
        self.receipt_pub = p256_public_bytes(receipt_key)
        self.log: list[dict] = []
        self.policy = None
        self.revocation = None
        self.policy_status = self.load_policy(policy)
        self.revocation_status = self.load_revocation(revocation)
        self._last_revocation_epoch = revocation.epoch if self.revocation_status == "ok" else -1

    # -- lifecycle governance ------------------------------------------------
    def _quorum_ok(self, payload: bytes, signatures: dict) -> bool:
        valid = set()
        for admin_id, sig in signatures.items():
            pub = self.admin_pubs.get(admin_id)
            if pub and p256_verify(pub, sig, payload):
                valid.add(admin_id)
        return len(valid) >= self.quorum

    def load_policy(self, policy: PlatformPolicy) -> str:
        if not self._quorum_ok(policy.payload(), policy.signatures):
            return "policy_quorum_not_met"
        if policy.epoch < self.counter.value:
            return "policy_rollback_below_monotonic_counter"
        self.policy = policy
        self.counter.advance_to(policy.epoch)
        self.policy_status = "ok"
        return "ok"

    def load_revocation(self, rl: RevocationList) -> str:
        if not p256_verify(self.revocation_authority_pub, rl.signature, rl.payload()):
            return "revocation_list_signature_invalid"
        if hasattr(self, "_last_revocation_epoch") and rl.epoch < self._last_revocation_epoch:
            return "revocation_list_rollback"
        self.revocation = rl
        self._last_revocation_epoch = rl.epoch
        self.revocation_status = "ok"
        for dev in rl.revoked_credentials:
            if dev in self.verifier.records:
                self.verifier.revoke(dev)
        return "ok"

    # -- the gate ------------------------------------------------------------
    def request_release(
        self,
        operator: SimulatedCredential,
        pin: str | None,
        platform_components: dict,
        weights: bytes,
        manifest: ModelManifest,
        channel: ChannelModel | None = None,
        ber: float = 0.0,
    ) -> dict:
        reasons: list[str] = []

        # 1. platform
        if self.policy_status != "ok" or self.policy is None:
            reasons.append("platform_policy_invalid:" + self.policy_status)
        else:
            measured = measure_platform(platform_components)
            for comp in PLATFORM_COMPONENTS:
                if comp not in measured or not ct_equal(
                    measured[comp].encode(), self.policy.golden.get(comp, "").encode()
                ):
                    reasons.append("platform_measurement_mismatch:" + comp)
            if self.policy.epoch < self.counter.value:
                reasons.append("platform_policy_rollback")

        # 2. model provenance and anti-rollback
        if not p256_verify(self.model_publisher_pub, manifest.signature, manifest.payload()):
            reasons.append("model_manifest_signature_invalid")
        root, _ = merkle_root(weights)
        if len(weights) != manifest.size or not ct_equal(root, manifest.merkle_root):
            reasons.append("model_weights_digest_mismatch")
        if self.policy is not None:
            floor = self.policy.min_model_versions.get(manifest.model_id, 0)
            if manifest.version < floor:
                reasons.append("model_rollback_below_minimum_version")
        if self.revocation_status != "ok" or self.revocation is None:
            reasons.append("revocation_list_invalid")
        elif [manifest.model_id, manifest.version] in self.revocation.revoked_models:
            reasons.append("model_revoked")

        # 3. operator presence (SKU 7 / SKU 2) with PIN and proximity
        op: AccessDecision = self.verifier.authenticate(
            operator, purpose="ai-release", channel=channel, ber=ber, pin=pin
        )
        if not op.granted:
            reasons.append("operator_authentication_failed:" + op.reason)
        elif op.device_id in (self.revocation.revoked_credentials if self.revocation else []):
            reasons.append("operator_credential_revoked")

        released = not reasons
        receipt = {
            "type": "attestation-receipt-v1",
            "time_unix": int(time.time()),
            "decision": "RELEASE" if released else "DENY",
            "reasons": reasons,
            "operator_device": op.device_id,
            "model_id": manifest.model_id,
            "model_version": manifest.version,
            "model_merkle_root": manifest.merkle_root.hex(),
            "policy_epoch": None if self.policy is None else self.policy.epoch,
            "prev_receipt_hash": self.log[-1]["receipt_hash"] if self.log else "00" * 32,
        }
        body = canonical(receipt)
        receipt["signature"] = p256_sign(self.receipt_key, body).hex()
        receipt["receipt_hash"] = sha256(body).hex()
        self.log.append(receipt)
        return {
            "released": released,
            "reasons": reasons,
            "release_token": random_bytes(32) if released else None,
            "receipt": receipt,
            "operator": op,
        }


def verify_receipt_chain(log: list[dict], receipt_pub: bytes) -> bool:
    prev = "00" * 32
    for r in log:
        body = {k: v for k, v in r.items() if k not in ("signature", "receipt_hash")}
        data = canonical(body)
        if r["prev_receipt_hash"] != prev:
            return False
        if sha256(data).hex() != r["receipt_hash"]:
            return False
        if not p256_verify(receipt_pub, bytes.fromhex(r["signature"]), data):
            return False
        prev = r["receipt_hash"]
    return True

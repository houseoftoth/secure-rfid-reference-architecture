"""Simulated credentials (SKU 2 GovWorker badge, SKU 7 LocalCore token) and the
local verifier that authenticates them.

SIMULATION ONLY. Messages are Python objects exchanged in-process.

Protocol (one session), following Chapters 1 and 3 and Appendix A:
  1. Credential reconstructs K from its PUF (after verifying the signed
     enrollment record) and sends a rotating pseudonym
         ID_e = HMAC(K, state_e || epoch_e || "id")
     plus a fresh tag nonce N_T.
  2. Verifier looks up ID_e across a bounded window of ratchet states for each
     enrolled credential. Unknown pseudonyms are rejected.
  3. Verifier sends a fresh nonce N_R.
  4. Credential returns TAG_AUTH = HMAC(K, "tag"||ID_e||N_T||N_R||purpose).
  5. Simulated distance bounding runs (64 rounds, 1.5 m target).
  6. Verifier returns VER_AUTH = HMAC(K, "ver"||...||db_ok) and the decision.
     The credential advances its ratchet only after verifying VER_AUTH with
     db_ok = 1, so a failed or interrupted session does not move the tag.
  7. On success both sides ratchet: state_{e+1} = HMAC(K, state_e || "next").

Resynchronisation: the verifier accepts pseudonyms from epoch
(server_epoch - BACK_WINDOW) through (server_epoch + AHEAD_WINDOW - 1).
The backward window lets a credential that missed the verifier's confirmation
(verifier advanced, credential did not) recover. Captured old pseudonyms that
fall inside the backward window are still useless on their own because every
session needs a fresh MAC over the verifier nonce and fresh distance-bounding
responses.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .crypto_utils import ct_equal, hmac_sha256, random_bytes
from .distance_bounding import ChannelModel, DBConfig, DBResult, run_distance_bounding
from .puf import (
    CredentialSecureCore,
    EnrollmentRecord,
    EnrollmentRecordError,
    ReconstructionError,
    SimulatedSiliconPUF,
)

BACK_WINDOW = 1
AHEAD_WINDOW = 8


def ratchet_next(key: bytes, state: bytes) -> bytes:
    return hmac_sha256(key, state, b"next")[:16]


def pseudonym(key: bytes, state: bytes, epoch: int) -> bytes:
    return hmac_sha256(key, state, epoch.to_bytes(8, "big"), b"id")[:16]


def _mac(key: bytes, label: bytes, pid: bytes, n_t: bytes, n_r: bytes, purpose: str, extra: bytes = b"") -> bytes:
    return hmac_sha256(key, label, pid, n_t, n_r, purpose.encode(), extra)[:16]


@dataclass
class Transcript:
    """Records what an observer of the (simulated) air interface would see."""

    pseudonym: bytes
    n_tag: bytes
    n_reader: bytes | None = None
    tag_auth: bytes | None = None
    db_responses: list[int] = field(default_factory=list)


class SimulatedCredential:
    def __init__(
        self,
        label: str,
        sku: str,
        core: CredentialSecureCore,
        initial_state: bytes,
        pin: str | None = None,
    ):
        self.label = label
        self.sku = sku
        self.core = core
        self.state = initial_state
        self.epoch = 0
        self.pin_hash = None
        if pin is not None:
            self.set_pin(pin)
        self._pending = None

    def set_pin(self, pin: str) -> None:
        self.pin_hash = hmac_sha256(b"pin-stretch-sim", pin.encode())

    # -- session steps -------------------------------------------------------
    def start_session(self, ber: float = 0.0):
        """Power-up: reconstruct key, emit rotating pseudonym and tag nonce."""
        try:
            vk = self.core.reconstruct(ber=ber)
        except (EnrollmentRecordError, ReconstructionError) as exc:
            self._pending = None
            return None, str(exc)
        n_t = random_bytes(16)
        pid = pseudonym(vk.value, self.state, self.epoch)
        self._pending = {"vk": vk, "n_t": n_t, "pid": pid}
        return (pid, n_t), None

    def answer_challenge(self, n_r: bytes, purpose: str, pin: str | None = None) -> bytes | None:
        p = self._pending
        if p is None:
            return None
        key = p["vk"].value
        p["n_r"] = n_r
        p["purpose"] = purpose
        extra = b""
        if self.pin_hash is not None:
            if pin is None:
                self.end_session()
                return None
            entered = hmac_sha256(b"pin-stretch-sim", pin.encode())
            if not ct_equal(entered, self.pin_hash):
                self.end_session()
                return None
            extra = hmac_sha256(key, self.pin_hash, n_r, b"pin-proof")
            p["pin_proof"] = extra
        mac = _mac(key, b"tag", p["pid"], p["n_t"], n_r, purpose, extra)
        return mac

    def db_key(self) -> bytes | None:
        return None if self._pending is None else self._pending["vk"].value

    def finish(self, ver_auth: bytes, db_ok: bool) -> bool:
        """Verify the verifier and advance the ratchet only on confirmed success."""
        p = self._pending
        if p is None:
            return False
        key = p["vk"].value
        extra = p.get("pin_proof", b"")
        expect = _mac(key, b"ver", p["pid"], p["n_t"], p["n_r"], p["purpose"], extra + (b"\x01" if db_ok else b"\x00"))
        ok = ct_equal(expect, ver_auth) and db_ok
        if ok:
            self.state = ratchet_next(key, self.state)
            self.epoch += 1
        self.end_session()
        return ok

    def end_session(self) -> None:
        if self._pending is not None:
            self._pending["vk"].wipe()
        self._pending = None


@dataclass
class VerifierRecord:
    device_id: str
    sku: str
    key: bytes
    state0: bytes
    server_epoch: int = 0
    revoked: bool = False
    credential_bits: str = ""
    allowed_purposes: tuple = ("door", "ai-release")
    pin_hash: bytes | None = None
    role: str = "operator"


@dataclass
class AccessDecision:
    granted: bool
    reason: str
    device_id: str | None = None
    sku: str | None = None
    matched_epoch: int | None = None
    resynchronised: bool = False
    db: DBResult | None = None
    credential_bits: str | None = None
    role: str | None = None
    transcript: Transcript | None = None


class LocalVerifier:
    """Offline verifier (door bridge reader logic or SKU 8 front-panel reader)."""

    def __init__(self, db_cfg: DBConfig | None = None):
        self.records: dict[str, VerifierRecord] = {}
        self.db_cfg = db_cfg or DBConfig()
        self.audit: list[dict] = []

    def register(self, rec: VerifierRecord) -> None:
        self.records[rec.device_id] = rec

    def revoke(self, device_id: str) -> None:
        self.records[device_id].revoked = True

    def _lookup(self, pid: bytes):
        for rec in self.records.values():
            # walk ratchet from state0 up to server_epoch + AHEAD_WINDOW
            state = rec.state0
            top = rec.server_epoch + AHEAD_WINDOW
            bottom = max(0, rec.server_epoch - BACK_WINDOW)
            for e in range(0, top):
                if e >= bottom and ct_equal(pseudonym(rec.key, state, e), pid):
                    return rec, e
                state = ratchet_next(rec.key, state)
        return None, None

    def _state_at(self, rec: VerifierRecord, epoch: int) -> bytes:
        state = rec.state0
        for _ in range(epoch):
            state = ratchet_next(rec.key, state)
        return state

    def authenticate(
        self,
        cred: SimulatedCredential,
        purpose: str = "door",
        channel: ChannelModel | None = None,
        ber: float = 0.0,
        pin: str | None = None,
        replay: Transcript | None = None,
        interrupt_before_confirm: bool = False,
    ) -> AccessDecision:
        """Run one session. `replay` substitutes a previously captured transcript
        (abstract replay input). `interrupt_before_confirm` models the credential
        leaving the field before it receives the verifier confirmation."""
        channel = channel or ChannelModel()

        if replay is None:
            started, err = cred.start_session(ber=ber)
            if started is None:
                return self._deny("credential_reconstruction_failed:" + err)
            pid, n_t = started
        else:
            pid, n_t = replay.pseudonym, replay.n_tag
        tr = Transcript(pseudonym=pid, n_tag=n_t)

        rec, epoch = self._lookup(pid)
        n_r = random_bytes(16)
        tr.n_reader = n_r
        if rec is None:
            if replay is None:
                cred.end_session()
            return self._deny("unknown_or_expired_pseudonym", transcript=tr)

        if replay is None:
            tag_auth = cred.answer_challenge(n_r, purpose, pin=pin)
        else:
            tag_auth = replay.tag_auth
        tr.tag_auth = tag_auth

        extra = b""
        if rec.pin_hash is not None:
            if replay is None:
                p = cred._pending
                extra = b"" if p is None else p.get("pin_proof", b"")
            else:
                extra = getattr(replay, "pin_proof", b"")
            if not extra:
                if replay is None:
                    cred.end_session()
                return self._deny("pin_required_or_missing", rec, transcript=tr)
            if pin is None or not ct_equal(extra, hmac_sha256(rec.key, rec.pin_hash, n_r, b"pin-proof")):
                if replay is None:
                    cred.end_session()
                return self._deny("pin_verification_failed", rec, transcript=tr)

        if tag_auth is None or not ct_equal(tag_auth, _mac(rec.key, b"tag", pid, n_t, n_r, purpose, extra)):
            if replay is None:
                cred.end_session()
            return self._deny("tag_authentication_failed", rec, transcript=tr)

        if purpose not in rec.allowed_purposes:
            if replay is None:
                cred.end_session()
            return self._deny("purpose_not_permitted", rec, transcript=tr)

        tag_key = None if replay is not None else cred.db_key()
        db = run_distance_bounding(
            rec.key,
            tag_key,
            n_r,
            n_t,
            channel,
            self.db_cfg,
            preset_responses=(replay.db_responses if replay is not None and replay.db_responses else ([0] * self.db_cfg.rounds if replay is not None else None)),
        )
        tr.db_responses = []  # responses are checked round by round; not retained

        if rec.revoked:
            decision = self._deny("credential_revoked", rec, transcript=tr)
            db_ok = False
        elif not db.passed:
            decision = self._deny("distance_bounding_failed:" + db.reason, rec, transcript=tr)
            db_ok = False
        else:
            db_ok = True
            decision = AccessDecision(
                granted=True,
                reason="access_granted",
                device_id=rec.device_id,
                sku=rec.sku,
                matched_epoch=epoch,
                resynchronised=(epoch != rec.server_epoch),
                db=db,
                credential_bits=rec.credential_bits,
                role=rec.role,
                transcript=tr,
            )

        ver_auth = _mac(rec.key, b"ver", pid, n_t, n_r, purpose, extra + (b"\x01" if db_ok else b"\x00"))
        if replay is None and not interrupt_before_confirm:
            cred.finish(ver_auth, db_ok)
        elif replay is None:
            cred.end_session()  # confirmation never arrives; credential keeps its epoch

        if decision.granted:
            # verifier advances to matched_epoch + 1
            rec.server_epoch = epoch + 1
            self.audit.append({"event": "grant", "device_id": rec.device_id, "epoch": epoch, "purpose": purpose})
        else:
            decision.db = db
            self.audit.append({"event": "deny", "device_id": rec.device_id, "reason": decision.reason, "purpose": purpose})
        return decision

    def _deny(self, reason, rec: VerifierRecord | None = None, transcript=None) -> AccessDecision:
        d = AccessDecision(
            granted=False,
            reason=reason,
            device_id=None if rec is None else rec.device_id,
            sku=None if rec is None else rec.sku,
            transcript=transcript,
        )
        if rec is None:
            self.audit.append({"event": "deny", "device_id": None, "reason": reason})
        return d


def make_credential(
    authority,
    device_id: str,
    sku: str,
    label: str,
    seed: int | None = None,
    pin: str | None = None,
) -> tuple[SimulatedCredential, bytes, bytes]:
    """Enroll a simulated credential. Returns (credential, verifier_key, initial_state)."""
    puf = SimulatedSiliconPUF(seed=seed)
    record: EnrollmentRecord = authority.enroll(device_id, puf)
    core = CredentialSecureCore(record=record, puf=puf, trust_anchor_pub=authority.public_key)
    key = authority.verifier_keys[device_id]
    state0 = random_bytes(16)
    return SimulatedCredential(label, sku, core, state0, pin=pin), key, state0

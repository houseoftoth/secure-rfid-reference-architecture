"""SKU 2 GovWorker bridge reader: simulated OSDP v2.2 Secure Channel to a panel.

SIMULATION ONLY and NOT a conformant OSDP implementation. It models the
Appendix A.3 profile:
  * AES-128 Secure Channel with a uniquely provisioned SCBK (install-mode
    SCBK-D disabled after commissioning).
  * Handshake shaped like osdp_CHLNG -> osdp_CCRYPT -> osdp_SCRYPT -> osdp_RMAC_I,
    deriving S-ENC, S-MAC1, S-MAC2.
  * Payload encryption with AES-128-CBC (IV = inverted last received MAC) and a
    chained 4-byte MAC, following the OSDP Secure Channel pattern.
  * Access granted -> osdp_RAW credential bits; security telemetry -> osdp_MFGREP
    with a PLACEHOLDER 3-byte OUI (no OUI has been registered).
  * Fail-closed: any denial suppresses credential forwarding and raises an alarm.
Interoperability with real panels and the purchased SIA OSDP v2.2 text have not
been checked.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .credentials import AccessDecision, LocalVerifier, SimulatedCredential
from .crypto_utils import (
    aes_cbc_decrypt,
    aes_cbc_encrypt,
    aes_cmac,
    aes_ecb_decrypt_block,
    aes_ecb_encrypt_block,
    ct_equal,
    pad80,
    random_bytes,
    unpad80,
)
from .distance_bounding import ChannelModel

PLACEHOLDER_OUI = b"\x00\x00\x00"  # placeholder only; a real OUI must be registered with IEEE
INSTALL_MODE_SCBK_D = bytes.fromhex("303132333435363738393A3B3C3D3E3F")  # well-known default, refused


class SecureChannelError(Exception):
    pass


def _derive(scbk: bytes, prefix: bytes, rnd_a: bytes) -> bytes:
    return aes_ecb_encrypt_block(scbk, prefix + rnd_a[:6] + b"\x00" * 8)


@dataclass
class Frame:
    name: str
    payload: bytes
    mac: bytes | None = None
    encrypted: bool = False


class _SCPeer:
    def __init__(self):
        self.s_enc = self.s_mac1 = self.s_mac2 = None
        self.last_mac = None
        self.established = False

    def _iv_for_send(self) -> bytes:
        return bytes(b ^ 0xFF for b in self.last_mac)

    def seal(self, name: str, payload: bytes) -> Frame:
        if not self.established:
            raise SecureChannelError("secure channel not established")
        ct = aes_cbc_encrypt(self.s_enc, self._iv_for_send(), pad80(payload))
        body = name.encode() + ct
        full = aes_cbc_encrypt(self.s_mac1, self.last_mac, pad80(body))
        mac = aes_ecb_encrypt_block(self.s_mac2, full[-16:])[:4]
        self.last_mac = mac + b"\x00" * 12
        return Frame(name, ct, mac, True)

    def open(self, frame: Frame) -> bytes:
        if not self.established:
            raise SecureChannelError("secure channel not established")
        if frame.mac is None:
            raise SecureChannelError("plaintext frame rejected while secure channel active")
        body = frame.name.encode() + frame.payload
        full = aes_cbc_encrypt(self.s_mac1, self.last_mac, pad80(body))
        expect = aes_ecb_encrypt_block(self.s_mac2, full[-16:])[:4]
        if not ct_equal(expect, frame.mac):
            self.established = False  # fail closed: drop the channel on MAC fault
            raise SecureChannelError("secure channel MAC fault")
        self.last_mac = frame.mac + b"\x00" * 12
        iv = bytes(b ^ 0xFF for b in (self._prev_mac))
        return unpad80(aes_cbc_decrypt(self.s_enc, iv, frame.payload))


class ControlPanel(_SCPeer):
    """Simulated legacy access-control panel (OSDP Control Panel role)."""

    def __init__(self, scbk: bytes):
        super().__init__()
        self.scbk = scbk
        self.rnd_a = b""
        self.received: list[tuple[str, bytes]] = []

    def begin(self) -> Frame:
        self.rnd_a = random_bytes(8)
        return Frame("osdp_CHLNG", self.rnd_a)

    def on_ccrypt(self, frame: Frame, scrypt_out: list) -> Frame:
        self.rnd_b = frame.payload[:8]
        client_cryptogram = frame.payload[8:24]
        self.s_enc = _derive(self.scbk, b"\x01\x82", self.rnd_a)
        self.s_mac1 = _derive(self.scbk, b"\x01\x01", self.rnd_a)
        self.s_mac2 = _derive(self.scbk, b"\x01\x02", self.rnd_a)
        expect = aes_ecb_encrypt_block(self.s_enc, self.rnd_a + self.rnd_b)
        if not ct_equal(expect, client_cryptogram):
            raise SecureChannelError("PD cryptogram mismatch (wrong SCBK?)")
        server_cryptogram = aes_ecb_encrypt_block(self.s_enc, self.rnd_b + self.rnd_a)
        return Frame("osdp_SCRYPT", server_cryptogram)

    def on_rmac_i(self, frame: Frame) -> None:
        expect = aes_ecb_encrypt_block(
            self.s_mac2, aes_ecb_encrypt_block(self.s_mac1, self.rnd_a + self.rnd_b)
        )
        if not ct_equal(expect, frame.payload):
            raise SecureChannelError("initial RMAC mismatch")
        self.last_mac = frame.payload
        self.established = True

    def receive(self, frame: Frame) -> bytes:
        self._prev_mac = self.last_mac
        data = self.open(frame)
        self.received.append((frame.name, data))
        return data


class BridgeReaderPD(_SCPeer):
    """SKU 2 bridge reader peripheral device."""

    def __init__(self, scbk: bytes, verifier: LocalVerifier, commissioned: bool = True):
        super().__init__()
        if commissioned and scbk == INSTALL_MODE_SCBK_D:
            raise SecureChannelError("install-mode SCBK-D must be replaced before commissioning")
        self.scbk = scbk
        self.verifier = verifier
        self.alarms: list[dict] = []

    def on_chlng(self, frame: Frame) -> Frame:
        self.rnd_a = frame.payload
        self.rnd_b = random_bytes(8)
        self.s_enc = _derive(self.scbk, b"\x01\x82", self.rnd_a)
        self.s_mac1 = _derive(self.scbk, b"\x01\x01", self.rnd_a)
        self.s_mac2 = _derive(self.scbk, b"\x01\x02", self.rnd_a)
        client_cryptogram = aes_ecb_encrypt_block(self.s_enc, self.rnd_a + self.rnd_b)
        return Frame("osdp_CCRYPT", self.rnd_b + client_cryptogram + b"\x00" * 8)

    def on_scrypt(self, frame: Frame) -> Frame:
        expect = aes_ecb_encrypt_block(self.s_enc, self.rnd_b + self.rnd_a)
        if not ct_equal(expect, frame.payload):
            raise SecureChannelError("CP cryptogram mismatch")
        rmac_i = aes_ecb_encrypt_block(
            self.s_mac2, aes_ecb_encrypt_block(self.s_mac1, self.rnd_a + self.rnd_b)
        )
        self.last_mac = rmac_i
        self.established = True
        return Frame("osdp_RMAC_I", rmac_i)

    def badge_tap(
        self,
        cred: SimulatedCredential,
        channel: ChannelModel | None = None,
        tamper_loop_broken: bool = False,
        **kw,
    ) -> tuple[AccessDecision, list[Frame]]:
        decision = self.verifier.authenticate(cred, purpose="door", channel=channel, **kw)
        frames: list[Frame] = []
        if tamper_loop_broken:
            decision.granted = False
            decision.reason = "reader_tamper_loop_open"
        if decision.granted:
            bits = (decision.credential_bits or "").encode()
            frames.append(self.seal("osdp_RAW", bits))
        else:
            self.alarms.append({"alarm": "access_denied", "reason": decision.reason})
        telemetry = {
            "db_pass": bool(decision.db and decision.db.passed),
            "tamper": tamper_loop_broken,
            "resync": decision.resynchronised,
            "reason": decision.reason,
        }
        payload = PLACEHOLDER_OUI + repr(sorted(telemetry.items())).encode()
        frames.append(self.seal("osdp_MFGREP", payload))
        return decision, frames


def establish_secure_channel(cp: ControlPanel, pd: BridgeReaderPD) -> None:
    chlng = cp.begin()
    ccrypt = pd.on_chlng(chlng)
    scrypt = cp.on_ccrypt(ccrypt, [])
    rmac = pd.on_scrypt(scrypt)
    cp.on_rmac_i(rmac)

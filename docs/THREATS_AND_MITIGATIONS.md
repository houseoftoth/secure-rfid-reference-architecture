# Threats and Mitigations — Phase-1 Design

Author attribution: Sasha Toth reference architecture.
**Simulated** means exercised by the Python test suite. **Hardware** means it needs real boards and lab work, which has not been done.

| Threat | Mitigation in the design | Where | Status |
|---|---|---|---|
| Stored key extracted from a captured credential | Key reconstructed from PUF at use time; only signed helper data stored | `phase1/puf.py` | Simulated logic only; PUF behaviour is synthetic |
| Helper-data tampering | Enrollment record signed by independent enrollment authority; verified before decoding | `phase1/puf.py` | Simulated: tampered helper data rejected before decoding |
| Circular authentication of helper data | Signature uses enrollment authority key, not the reconstructed key | `phase1/puf.py` | Simulated |
| Relay of credential to a distant reader | Distance bounding, 1.5 m target, 64 rounds, k-of-n threshold | `phase1/distance_bounding.py` | Simulated timing only; real UWB timing not measured |
| Tracking via static identifiers | Rotating pseudonyms from a one-way ratchet | `phase1/credentials.py` | Simulated |
| Replay of captured session | Fresh verifier nonce in every MAC; distance-bounding vectors derived from fresh nonces | `phase1/credentials.py` | Simulated: replay rejected |
| Desynchronisation after interrupted tap | Backward/forward lookup window | `phase1/credentials.py` | Simulated: resync works |
| Lost or stolen credential still accepted | Revocation list checked by verifier | `phase1/credentials.py`, `airgap_attestor.py` | Simulated |
| Legacy panel link tampering | OSDP Secure Channel model with chained MAC; fail closed | `phase1/osdp_bridge.py` | Simulated model, not conformance tested |
| Trojanised or modified model weights | ECDSA P-256-signed manifest over Merkle root; chunk re-hash | `phase1/airgap_attestor.py` | Simulated: tampered model rejected |
| Rollback to older vulnerable model/policy | Minimum version per model; monotonic policy counter | `phase1/airgap_attestor.py` | Simulated: rollback rejected |
| Modified boot chain | Platform measurements compared with quorum-signed policy | `phase1/airgap_attestor.py` | Simulated |
| Unauthorised operator | SKU 7 token + PIN + proximity | `phase1/airgap_attestor.py` | Simulated |
| Audit log edits | Signed, hash-chained receipts | `phase1/airgap_attestor.py` | Simulated |
| Physical tampering with reader/attestor | Lid switch + mesh loop, fail-closed response | hardware + `firmware/` | Designed only; not built |
| Unsigned firmware | ROM secure boot | `firmware/` | Planned; not provisioned |
| Debug port abuse | Debug authentication/disable | `firmware/` | Planned; not tested |
| Side-channel / fault attacks | To be assessed per lab plan | `docs/SECURITY_LAB_TEST_PLAN.md` | Not tested |

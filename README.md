# Phase-1 Prototype — Sasha Toth Reference Architecture

An open invention project for advancing secure technology.

## Concept illustrations

The three images below are **concept illustrations** of the planned Phase-1 products. They are design artwork, not photographs of built devices. None of these products has been manufactured.

**SKU 7 LocalCore** — concept illustration, not a built device.

![SKU 7 LocalCore concept illustration, not a built device](images/sku7-localcore-concept.jpg)

**SKU 2 GovWorker card and reader** — concept illustration, not a built device.

![SKU 2 GovWorker card and reader concept illustration, not a built device](images/sku2-govworker-concept.jpg)

**SKU 8 AirGap Node Attestor** — concept illustration, not a built device.

![SKU 8 AirGap Node Attestor concept illustration, not a built device](images/sku8-airgap-concept.jpg)

This repository shares a reference architecture for hardware-rooted security: silicon PUF identity, proximity checks against relay attacks, privacy-preserving rotating identifiers, and a local release gate for air-gapped AI. The goal is invention and security in the new technology revolution: to put a clear, testable design in the open so engineers, researchers and students can study it, test it, criticise it and improve it.

**SIMULATION AND UNBUILT DESIGN ONLY.** This repository contains:
1. A fully local **Python software simulation** of the Phase-1 products: **SKU 7 LocalCore**, **SKU 2 GovWorker / OSDP bridge**, and **SKU 8 AirGap Node Attestor**.
2. An **unbuilt KiCad bench-board design** (schematic, routed PCB, BOM). The board has not been fabricated.
3. **Defensive firmware** that compiles for Cortex-M33, with host tests, and a **planned** security lab test plan.
4. Documentation and a short PDF report.

Nothing here has been built, flashed, measured on hardware, or validated by a third party. Passing simulation tests shows that the protocol logic behaves as specified for the tested cases. It does not show that the hardware, RF timing, PUF reliability or side-channel resistance meet any target.

Author attribution: **Sasha Toth**.

## Open invention
- The design, simulation, tests and draft hardware files are shared so others can reproduce the results and find weaknesses.
- Security claims are stated only as far as the evidence goes. Simulated results are labelled as simulation; hardware results do not exist yet.
- Contributions that strengthen the security analysis, the bench design or the test coverage are welcome.
- The work is defensive: it describes how protections are designed and checked, not how to attack systems.

## Quick start (simulation)
Requires Python 3.10+ and the `cryptography` package.

```bash
python3 -m pip install -r requirements.txt
python3 -m unittest discover -s tests -v
python3 tools/run_demo.py               # writes results/scenario_results.json
python3 tools/make_report.py            # rebuilds the PDF report (needs weasyprint)
```

## What the simulation does
| Area | Implementation | File |
|---|---|---|
| Noisy PUF + fuzzy extractor | Simulated silicon response, von Neumann debiasing, code-offset construction with repetition-31 code, HKDF-SHA-256 key derivation | `phase1/puf.py` |
| Signed enrollment record | Enrollment authority signs (device_id, helper data, ECC profile, epoch, salt, selection map) with ECDSA P-256; credential verifies against the authority public key **before** decoding | `phase1/puf.py` |
| Mutual authentication | HMAC-SHA-256 challenge-response with fresh nonces on both sides | `phase1/credentials.py` |
| Distance bounding | Hancke–Kuhn-style 64-round fast phase, simulated round-trip timing, 1.5 m target, k-of-n acceptance | `phase1/distance_bounding.py` |
| Rotating privacy identifiers | Pseudonym from ratchet state; state ratchets after confirmed success | `phase1/credentials.py` |
| Resynchronisation | Verifier accepts a bounded window of epochs (1 back, 8 ahead) | `phase1/credentials.py` |
| Revocation and access decision | Revocation flag; grant/deny with reason | `phase1/credentials.py` |
| SKU 2 OSDP bridge | Model of OSDP v2.2 Secure Channel (AES-128), osdp_RAW on grant, fail closed on denial | `phase1/osdp_bridge.py` |
| SKU 8 local-AI release gate | Platform measurements vs quorum-signed policy, signed model manifest over Merkle root, anti-rollback, signed revocation list, SKU 7 operator token + PIN + proximity, signed hash-chained receipts. No cloud, no network. | `phase1/airgap_attestor.py` |

## How it was tested
- Automated suite: `python3 -m unittest discover -s tests -v`. Saved output: `results/unittest_results.txt`.
- End-to-end scenarios: `python3 tools/run_demo.py`. Saved output: `results/scenario_results.json`.
- Tests cover normal operation and rejection of tampered helper data, replayed sessions, out-of-range distance, revoked credentials, tampered models and rollback, plus PIN, platform-measurement, policy-quorum and OSDP secure-channel checks.
- KiCad ERC/DRC results for the unbuilt board are in `docs/VERIFICATION_LOG.md`.

## How vulnerabilities are mitigated
See `docs/THREATS_AND_MITIGATIONS.md`, which lists each threat, the mitigation, and whether it was exercised in simulation or still needs hardware testing.

## Repository layout
```
phase1/                 simulation package
tests/                  automated tests (unittest)
tools/                  demo and report scripts
results/                saved test and demo output
hardware/               unbuilt KiCad bench board, routed PCB, BOM, datasheet links, design notes
firmware/               defensive firmware, host tests, and notes (compiled for link check, not flashed)
docs/                   threats/mitigations, lab test plan, engineering plan, verification log
report/                 PDF report
images/                 concept illustrations of the three Phase-1 products (not built devices)
```

## Hardware (unbuilt)
See `hardware/HARDWARE_DESIGN.md` and `docs/PINOUT_UWB_NFC.md`. The routed PCB is the saved KiCad board. Rerunning `hardware/generate_pcb.py` recreates placement only and discards routing.

## Simulated vs hardware
| Done in simulation | Not yet done on hardware |
|---|---|
| PUF enrollment/reconstruction logic with synthetic noise | Real SRAM PUF stability, bias, aging, entropy |
| Signed helper-data verification before decoding | Secure provisioning of enrollment keys |
| Distance-bounding protocol logic with calculated timing | UWB timing, processing delay and jitter measurements |
| OSDP Secure Channel model, fail closed | Interoperability with real panels |
| SKU 8 release gate logic | Measured boot, secure storage, tamper response on a board |
| — | Side-channel and fault evaluation |

## Limitations
- The PUF is synthetic: independent random bits. Bias is modelled and reduced with von Neumann debiasing. Temperature, aging and spatial correlation are not modelled.
- Helper-data leakage is documented in `docs/PUF_HELPER_DATA_LEAKAGE.md`. The code-offset bound remains n − k = 3,840 bits. Real silicon correlation is not modelled.
- Distance-bounding timing is arithmetic, not measured. The 1.5 m bound is a proposed target.
- The OSDP Secure Channel is a simplified model and has not been checked against the SIA OSDP v2.2 specification or real panels.
- Signatures: application signatures are ECDSA P-256, matching the ATECC608B encoding. LPC55S69 ROM secure boot remains RSA. See `docs/SIGNATURE_ARCHITECTURE.md`.
- Python cannot guarantee memory zeroization.
- No formal security proof.

## Status
Published on GitHub as an open work in progress. The simulation, firmware and unbuilt board design remain at the stages described above.

## Licenses

- Software, firmware, scripts and documentation: MIT. See `LICENSE-SOFTWARE-MIT.txt`.
- Hardware design files: CERN-OHL-P-2.0. See `LICENSE-HARDWARE-CERN-OHL-P-2.0.txt`.
- Why these licenses: `LICENSE.md`.
- Manufacturer datasheets are linked, not redistributed: `hardware/DATASHEET_LINKS.md`.

## Additional notes

- Signature choice: `docs/SIGNATURE_ARCHITECTURE.md`.
- Pinouts, DWM3000 selection, and NFC matching: `docs/PINOUT_UWB_NFC.md`.
- Simulated PUF helper-data leakage: `docs/PUF_HELPER_DATA_LEAKAGE.md`.
- Firmware build and host tests: `firmware/FIRMWARE_SECURITY_NOTES.md`.

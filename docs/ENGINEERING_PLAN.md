# Phased Engineering Plan — From Simulation to Bench Prototype

Author attribution: Sasha Toth reference architecture.
Status: plan. Phases B onward have not started.

This plan serves the open invention goal: move the design from simulation toward measured evidence, and share what is learned.

## Phase A — Software simulation (done)
- Protocol logic for PUF enrollment/reconstruction, mutual authentication, distance bounding, rotating identifiers, resync, revocation, OSDP bridge model, SKU 8 release gate.
- Automated tests for normal and rejection cases.

## Phase B — Design review and dev-board bring-up
- Independent review of the bench-board schematic by an experienced hardware engineer.
- Resolve open items: NFC matching measurement, UWB timing measurement, and OSDP conformance. Application signatures are ECDSA P-256; ROM secure boot remains RSA.
- Bring up LPC55S69 and ATECC608B development boards; run lab tests L1–L5.

## Phase C — Bench prototype board
- Route the PCB (4 layers recommended for RF/grounding), design the NFC matching network, fabricate a small batch, assemble, bring up.
- Port simulation logic to firmware; measure PUF reconstruction across temperature (L6, L7).

## Phase D — RF and security evaluation
- UWB timing characterisation (L10) to decide whether a 1.5 m bound is realistic.
- Side-channel and fault evaluation (L8, L9) by experienced evaluators.
- OSDP interoperability test with a real panel.

## Phase E — Pilot
- Small pilot in a controlled site; certification planning (FCC/ISED, FIPS 140-3 as applicable).

## Who can do what

| Work | Junior engineer (under supervision) | Senior specialist needed |
|---|---|---|
| Run and extend the Python simulation and tests | Yes | Review of protocol choices |
| Documentation, BOM upkeep, test logs | Yes | — |
| Dev-board bring-up, flashing, scripted lab runs (L1–L5) | Yes, with supervision | Defining security configuration |
| Schematic capture cleanup, footprint checks, BOM verification | Yes, with review | Final schematic sign-off |
| PCB routing for digital/power sections | Partly, with review | RF layout, NFC matching, UWB, EMC |
| PUF characterisation and entropy/leakage analysis | Data collection | Statistical analysis and claims |
| Distance-bounding RF timing design | No | RF/UWB specialist |
| Cryptographic protocol design and formal review | No | Cryptographer |
| Side-channel and fault evaluation | No | Security evaluation lab / specialist |
| Secure provisioning, key ceremonies, certification | Assist | Security architect / certification lead |
| OSDP conformance and panel integration | Assist | Access-control integration engineer |

The full system is not a junior-engineer project. Junior engineers can contribute useful, supervised pieces, especially simulation, documentation, bring-up and test execution.

# Verification Log

Author attribution: Sasha Toth reference architecture.
Date: 2026-12-26 (America/Regina).

## Software simulation (executed)
- Command: `python3 -m unittest discover -s tests -v`
- Result: **49 tests run, 49 passed, 0 failures, 0 errors** (see `results/unittest_results.txt`).
- Command: `python3 tools/run_demo.py`
- Result: **13 of 13 scenarios behaved as expected**; attestation receipt chain valid (see `results/scenario_results.json`).
- Command: `python3 tools/puf_leakage_analysis.py`
- Result: simulation-only leakage figures saved in `results/puf_leakage_analysis.json` and discussed in `docs/PUF_HELPER_DATA_LEAKAGE.md`.
- Environment: Python 3.13.5, `cryptography` 43.0.0.

## Firmware (executed)
- Host tests: **18 checks, 0 failures** (`results/firmware_host_tests.txt`). Vectors were signed by the simulation's ECDSA P-256 implementation.
- Cortex-M33 link check: `arm-none-eabi-gcc` 14.2.1 produced `firmware/build/phase1_lpc55s69.elf` containing the manifest verifier and `mbedtls_ecdsa_verify`. Not flashed and not run on hardware. Newlib nosys warnings mean the image is a link check, not a board runtime.

## KiCad checks (executed, KiCad 9.0.2)
- Schematic ERC: **0 errors, 0 warnings**.
- PCB DRC after routing: **0 violations, 0 unconnected pads, 0 footprint errors**.
- Routing used Freerouting 2.6.0, then the NFC loop copper and its feed were restored by hand because the session import dropped the antenna tracks.

## Not done (hardware)
- No board fabricated or assembled.
- No firmware flashed.
- No PUF, RF, UWB timing, NFC, OSDP interoperability, tamper, side-channel or fault measurements.
- No third-party review.

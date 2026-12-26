# Firmware Security Notes (Defensive) — Phase-1 Bench Board

**Status: compiled and linked for Cortex-M33 as a link check. Host tests pass. Not flashed, not run on hardware, and not built with the NXP MCUXpresso SDK.**

Author attribution: Sasha Toth reference architecture.

## Files

- `firmware/phase1_security.c` and `firmware/phase1_security.h`: manifest verification, anti-rollback, tamper latch, secret wipe, fail-closed release gate.
- `firmware/phase1_p256.c`: ECDSA P-256 verification through Mbed TLS.
- `firmware/main_lpc55s69.c`: link-check entry point. GPIO, counter and secure-element drivers are not bound. Unbound inputs fail closed.
- `firmware/test_phase1_firmware.c`: host tests.
- `firmware/phase1_security_skeleton.c`: earlier skeleton, kept only as history. The current implementation is the files above.

## Behaviour

- Application manifests are verified with ECDSA P-256 / SHA-256. Public key is 64 bytes X || Y. Signature is 64 bytes r || s.
- The signed header includes the version, so rollback version is authenticated.
- A tamper latch, a digest mismatch, a bad signature, a version below the counter floor, or a counter read failure all reject the manifest.
- Lid-open or mesh mismatch latches tamper and wipes the supplied secret buffer. Release stays refused while tamper is latched.
- An unarmed mesh check fails closed.

## Secure boot

LPC55S69 ROM secure boot verifies RSASSA-PKCS1-v1_5 with RSA-2048 or RSA-4096 over SHA-256. Firmware cannot change that. It is separate from the P-256 application checks. See `docs/SIGNATURE_ARCHITECTURE.md`.

## Build results

Host tests: 18 checks, 0 failures. Saved in `results/firmware_host_tests.txt`.

Cortex-M33 link: `arm-none-eabi-gcc` 14.2.1, `-mcpu=cortex-m33 -mthumb`, produced `firmware/build/phase1_lpc55s69.elf`. The image contains `phase1_verify_manifest` and `mbedtls_ecdsa_verify`. Linked size was 55,284 bytes text, 1,368 bytes data, 388 bytes BSS. The linker reported newlib nosys stubs (`_close`, `_write`, and similar) that are not implemented. That is expected for this link check and means the image is not a board runtime.

No flashing, secure-boot provisioning, debug lockdown, or tamper test has been done on hardware.

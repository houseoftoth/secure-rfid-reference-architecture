# Signature architecture

Author attribution: Sasha Toth reference architecture.

## Decision

All application-level signatures use one algorithm:

- **ECDSA over NIST P-256 with SHA-256**
- deterministic signing (RFC 6979)
- public key: 64 bytes, X || Y
- signature: 64 bytes, raw r || s

That encoding is the one the ATECC608B Verify command uses for an external digest and an external public key. The Python simulation, the enrollment records, the SKU 8 manifests and receipts, and the firmware manifest verifier all use this format.

## Why the earlier mismatch existed

| Place | Algorithm | Role |
|---|---|---|
| Python simulation, first version | Ed25519 | Application signatures |
| ATECC608B | ECDSA P-256 | Hardware verification and key storage |
| LPC55S69 ROM secure boot | RSASSA-PKCS1-v1_5, RSA-2048 or RSA-4096, SHA-256 | Boot-time image verification inside the mask ROM |

Ed25519 is not what the secure element verifies. The ROM algorithm cannot be changed by firmware. Treating those as one algorithm was inconsistent.

## How it is consistent now

1. **Application signatures** (enrollment authority, model publisher, attestation receipts, and the firmware manifest checked by application code or by the ATECC608B) are ECDSA P-256. Ed25519 is no longer used by the simulation.
2. **Boot image signatures** remain RSA, because the LPC55S69 boot ROM verifies RSA only. This is a separate trust step that happens before application code runs. It does not sign enrollment records or model manifests.
3. The two layers use different keys and different purposes. A device can boot an RSA-signed image and then verify P-256 application records. Neither algorithm is asked to do the other's job.

## Firmware manifest

The defensive firmware checks a 108-byte manifest:

- bytes 0..3: magic `P1MF`
- bytes 4..7: version, little-endian
- bytes 8..11: payload length, little-endian
- bytes 12..43: SHA-256 of the payload
- bytes 44..107: ECDSA P-256 signature over SHA-256 of bytes 0..43

The signed header includes the version, so the anti-rollback version is covered by the signature. A failed counter read, a latched tamper flag, a bad digest, or a bad signature all reject the manifest.

This firmware check is not the ROM secure-boot check. ROM secure boot, if provisioned, still uses RSA.

## Not done

No key ceremony, no secure-element provisioning, and no ROM secure-boot provisioning have been performed. No hardware signature verification has been measured.

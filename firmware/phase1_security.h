/*
 * Phase-1 defensive firmware core.
 * Portable C11. No network, no cloud.
 * Author attribution: Sasha Toth reference architecture.
 *
 * Application signatures: ECDSA P-256 / SHA-256, public key 64 bytes X||Y,
 * signature 64 bytes r||s. This matches the Python simulation and the
 * ATECC608B Verify command encoding.
 *
 * LPC55S69 ROM secure boot is a separate mechanism and stays
 * RSASSA-PKCS1-v1_5 with RSA-2048 or RSA-4096. It is not replaced here.
 */
#ifndef PHASE1_SECURITY_H
#define PHASE1_SECURITY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PHASE1_PUBKEY_LEN 64u
#define PHASE1_SIG_LEN 64u
#define PHASE1_DIGEST_LEN 32u
#define PHASE1_MANIFEST_MAGIC "P1MF"
#define PHASE1_MANIFEST_HEADER_LEN 44u /* magic 4 + version 4 + length 4 + digest 32 */
#define PHASE1_MANIFEST_LEN 108u       /* header + signature 64 */
#define PHASE1_MAX_PAYLOAD 65536u

typedef enum {
    PHASE1_OK = 0,
    PHASE1_ERR_ARG,
    PHASE1_ERR_FORMAT,
    PHASE1_ERR_DIGEST,
    PHASE1_ERR_SIGNATURE,
    PHASE1_ERR_ROLLBACK,
    PHASE1_ERR_TAMPER,
    PHASE1_ERR_COUNTER
} phase1_status_t;

typedef struct {
    bool (*sha256)(const uint8_t *data, size_t len, uint8_t out[32]);
    bool (*verify_p256)(const uint8_t pub[64], const uint8_t digest[32], const uint8_t sig[64]);
    bool (*counter_read)(uint8_t counter_id, uint32_t *value);
} phase1_crypto_t;

typedef struct {
    uint32_t version;
    uint32_t payload_len;
    uint8_t digest[32];
    uint8_t signature[64];
} phase1_manifest_t;

typedef struct {
    bool latched;
    uint8_t mesh_expected;
    bool mesh_armed;
} phase1_tamper_t;

void phase1_secure_zero(void *buf, size_t len);
bool phase1_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);

phase1_status_t phase1_parse_manifest(const uint8_t *blob, size_t blob_len, phase1_manifest_t *out);

/* Signed message is magic || version_le || payload_len_le || digest.
 * The signature therefore binds the anti-rollback version to the payload. */
phase1_status_t phase1_verify_manifest(const phase1_crypto_t *crypto,
                                       const uint8_t publisher_pub[64],
                                       const uint8_t *manifest_blob, size_t manifest_len,
                                       const uint8_t *payload, size_t payload_len,
                                       uint8_t counter_id,
                                       bool tamper_latched);

void phase1_tamper_init(phase1_tamper_t *t);
void phase1_tamper_arm_mesh(phase1_tamper_t *t, uint8_t random_bit);
/* lid_closed: true when the lid switch holds the line closed.
 * mesh_level: sampled sense line, compared with the armed random bit. */
bool phase1_tamper_poll(phase1_tamper_t *t, bool lid_closed, bool mesh_level, void *secrets, size_t secrets_len);
bool phase1_tamper_latched(const phase1_tamper_t *t);

/* Release of a credential or model key is refused while tamper is latched. */
bool phase1_release_allowed(const phase1_tamper_t *t, bool policy_ok);

#endif

/*
 * Phase-1 defensive firmware core.
 * Author attribution: Sasha Toth reference architecture.
 */
#include "phase1_security.h"
#include <string.h>

void phase1_secure_zero(void *buf, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)buf;
    while (len--) {
        *p++ = 0;
    }
}

bool phase1_ct_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static uint32_t read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

phase1_status_t phase1_parse_manifest(const uint8_t *blob, size_t blob_len, phase1_manifest_t *out)
{
    if (blob == NULL || out == NULL) {
        return PHASE1_ERR_ARG;
    }
    if (blob_len != PHASE1_MANIFEST_LEN) {
        return PHASE1_ERR_FORMAT;
    }
    if (memcmp(blob, PHASE1_MANIFEST_MAGIC, 4) != 0) {
        return PHASE1_ERR_FORMAT;
    }
    out->version = read_le32(blob + 4);
    out->payload_len = read_le32(blob + 8);
    if (out->payload_len == 0 || out->payload_len > PHASE1_MAX_PAYLOAD) {
        return PHASE1_ERR_FORMAT;
    }
    memcpy(out->digest, blob + 12, 32);
    memcpy(out->signature, blob + 44, 64);
    return PHASE1_OK;
}

phase1_status_t phase1_verify_manifest(const phase1_crypto_t *crypto,
                                       const uint8_t publisher_pub[64],
                                       const uint8_t *manifest_blob, size_t manifest_len,
                                       const uint8_t *payload, size_t payload_len,
                                       uint8_t counter_id,
                                       bool tamper_latched)
{
    phase1_manifest_t m;
    uint8_t digest[32];
    uint8_t signed_msg[PHASE1_MANIFEST_HEADER_LEN];
    uint8_t signed_digest[32];
    uint32_t floor = 0;
    phase1_status_t st;

    if (crypto == NULL || publisher_pub == NULL || payload == NULL ||
        crypto->sha256 == NULL || crypto->verify_p256 == NULL || crypto->counter_read == NULL) {
        return PHASE1_ERR_ARG;
    }
    if (tamper_latched) {
        return PHASE1_ERR_TAMPER;
    }
    st = phase1_parse_manifest(manifest_blob, manifest_len, &m);
    if (st != PHASE1_OK) {
        return st;
    }
    if (payload_len != m.payload_len) {
        phase1_secure_zero(&m, sizeof m);
        return PHASE1_ERR_FORMAT;
    }
    if (!crypto->sha256(payload, payload_len, digest)) {
        phase1_secure_zero(&m, sizeof m);
        return PHASE1_ERR_DIGEST;
    }
    if (!phase1_ct_equal(digest, m.digest, 32)) {
        phase1_secure_zero(digest, sizeof digest);
        phase1_secure_zero(&m, sizeof m);
        return PHASE1_ERR_DIGEST;
    }

    memcpy(signed_msg, manifest_blob, PHASE1_MANIFEST_HEADER_LEN);
    if (!crypto->sha256(signed_msg, sizeof signed_msg, signed_digest)) {
        phase1_secure_zero(digest, sizeof digest);
        phase1_secure_zero(&m, sizeof m);
        return PHASE1_ERR_SIGNATURE;
    }
    if (!crypto->verify_p256(publisher_pub, signed_digest, m.signature)) {
        phase1_secure_zero(digest, sizeof digest);
        phase1_secure_zero(signed_digest, sizeof signed_digest);
        phase1_secure_zero(&m, sizeof m);
        return PHASE1_ERR_SIGNATURE;
    }
    if (!crypto->counter_read(counter_id, &floor)) {
        phase1_secure_zero(digest, sizeof digest);
        phase1_secure_zero(signed_digest, sizeof signed_digest);
        phase1_secure_zero(&m, sizeof m);
        return PHASE1_ERR_COUNTER;
    }
    if (m.version < floor) {
        phase1_secure_zero(digest, sizeof digest);
        phase1_secure_zero(signed_digest, sizeof signed_digest);
        phase1_secure_zero(&m, sizeof m);
        return PHASE1_ERR_ROLLBACK;
    }
    phase1_secure_zero(digest, sizeof digest);
    phase1_secure_zero(signed_digest, sizeof signed_digest);
    phase1_secure_zero(&m, sizeof m);
    return PHASE1_OK;
}

void phase1_tamper_init(phase1_tamper_t *t)
{
    t->latched = false;
    t->mesh_expected = 0;
    t->mesh_armed = false;
}

void phase1_tamper_arm_mesh(phase1_tamper_t *t, uint8_t random_bit)
{
    t->mesh_expected = (uint8_t)(random_bit & 1u);
    t->mesh_armed = true;
}

bool phase1_tamper_poll(phase1_tamper_t *t, bool lid_closed, bool mesh_level, void *secrets, size_t secrets_len)
{
    bool mesh_ok = t->mesh_armed && ((mesh_level ? 1u : 0u) == t->mesh_expected);
    if (!lid_closed || !mesh_ok) {
        t->latched = true;
        if (secrets != NULL && secrets_len > 0) {
            phase1_secure_zero(secrets, secrets_len);
        }
    }
    /* A new random pattern must be armed before the next poll. */
    t->mesh_armed = false;
    return !t->latched;
}

bool phase1_tamper_latched(const phase1_tamper_t *t)
{
    return t->latched;
}

bool phase1_release_allowed(const phase1_tamper_t *t, bool policy_ok)
{
    return policy_ok && !t->latched;
}

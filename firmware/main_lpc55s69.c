/*
 * LPC55S69 link target for the Phase-1 defensive firmware.
 * Compiled and linked only. Not flashed and not run on hardware.
 * Author attribution: Sasha Toth reference architecture.
 */
#include "phase1_security.h"
#include <stdint.h>

bool phase1_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
bool phase1_verify_p256(const uint8_t pub[64], const uint8_t digest[32], const uint8_t sig[64]);

/* Platform bindings are stubs for a link check. They are not board drivers. */
static bool counter_read_unprovisioned(uint8_t counter_id, uint32_t *value)
{
    (void)counter_id;
    (void)value;
    return false; /* fail closed until a real monotonic counter is bound */
}

static phase1_tamper_t g_tamper;

int main(void)
{
    phase1_crypto_t crypto = {
        .sha256 = phase1_sha256,
        .verify_p256 = phase1_verify_p256,
        .counter_read = counter_read_unprovisioned,
    };
    uint8_t session_secret[32] = {0};
    uint8_t publisher_pub[64] = {0};
    phase1_tamper_init(&g_tamper);
    phase1_tamper_arm_mesh(&g_tamper, 0);
    /* Without GPIO drivers the inputs are treated as unsafe: fail closed. */
    (void)phase1_tamper_poll(&g_tamper, false, false, session_secret, sizeof session_secret);
    (void)phase1_release_allowed(&g_tamper, false);
    /* Keep the verifier in the linked image for the link check. */
    (void)phase1_verify_manifest(&crypto, publisher_pub, session_secret, 0, session_secret, 0, 0, true);
    for (;;) {
    }
    return 0;
}

void Reset_Handler(void)
{
    (void)main();
}

__attribute__((section(".isr_vector"), used))
void (*const g_vectors[])(void) = {
    (void (*)(void))0x20010000, /* initial stack pointer, link-check only */
    Reset_Handler,
};

/* SUPERSEDED. See firmware/phase1_security.c. This skeleton is not the current firmware. */
/*
 * Phase-1 bench firmware - DEFENSIVE SECURITY SKELETON (NOT BUILT, NOT FLASHED)
 * ---------------------------------------------------------------------------
 * Target (planned): NXP LPC55S69 on the unbuilt Phase-1 bench board.
 * Status: design skeleton only. It has not been compiled against the NXP MCUXpresso
 * SDK, flashed, or run on hardware. SDK function names below are indicative and
 * must be checked against the SDK version used.
 *
 * Scope: secure boot configuration, debug-interface lockdown, tamper response,
 * and integrity checks. Defensive only.
 *
 * Author attribution: Sasha Toth reference architecture.
 */
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

/* ---------- Platform hooks (to be bound to the SDK / drivers) ---------- */
extern bool     rom_secure_boot_enabled(void);          /* CMPA/PFR configuration state */
extern bool     atecc_verify_p256(const uint8_t *pub, const uint8_t *digest, const uint8_t *sig);
extern bool     atecc_counter_read(uint8_t counter_id, uint32_t *value);
extern bool     atecc_counter_increment(uint8_t counter_id);
extern void     sha256(const uint8_t *data, uint32_t len, uint8_t out[32]);
extern uint32_t trng_u32(void);
extern void     log_event(const char *event);

/* ---------- 1. Secure boot ---------- */
/*
 * Plan:
 *  - Sign firmware images offline with an RSA-2048/4096 key (LPC55S6x ROM secure boot
 *    verifies RSASSA-PKCS1-v1_5 over SHA-256, per the LPC55S6x datasheet).
 *  - Store the SHA-256 hash of the root-of-trust public key hashes in the Protected
 *    Flash Region; enable secure boot in CMPA.
 *  - Keep the signing key offline; the device stores only public material.
 *  - Use the bootloader's image version field together with a monotonic counter for
 *    anti-rollback (see section 4).
 */
bool secure_boot_is_enforced(void)
{
    return rom_secure_boot_enabled();
}

/* ---------- 2. Debug-interface lockdown ---------- */
/*
 * Plan:
 *  - Development boards: leave debug open but use debug authentication where possible.
 *  - Pilot/production configuration: move the debug ports to the "disable" or
 *    "authenticate" debug-credential state (NXP Debug Authentication Protocol),
 *    disable ISP entry through the ROM configuration, and keep a documented,
 *    authenticated return path for failure analysis only.
 *  - Never ship production units with unrestricted SWD.
 */
typedef enum { DEBUG_OPEN_DEV_ONLY, DEBUG_AUTHENTICATED, DEBUG_DISABLED } debug_policy_t;

debug_policy_t current_debug_policy(void)
{
#ifdef PHASE1_DEV_BUILD
    return DEBUG_OPEN_DEV_ONLY;
#else
    return DEBUG_AUTHENTICATED;
#endif
}

/* ---------- 3. Tamper detection and response ---------- */
/*
 * Inputs on the bench board:
 *  - TAMPER_LID  (PIO0_15): lid switch, pulled up; opens when the lid is removed.
 *  - TAMPER_MESH (PIO0_17 drives, PIO0_16 senses): continuity loop with a fresh
 *    random pattern so a fixed short cannot easily satisfy the check.
 * Response (fail closed):
 *  - wipe volatile keys and session state,
 *  - refuse credential forwarding / key release,
 *  - latch a tamper flag in a secure counter/record for later audit.
 */
extern bool gpio_read(uint8_t pin);
extern void gpio_write(uint8_t pin, bool level);
extern void wipe_volatile_secrets(void);

#define PIN_TAMPER_LID         15
#define PIN_TAMPER_MESH_SENSE  16
#define PIN_TAMPER_MESH_DRIVE  17

static bool g_tamper_latched = false;

bool tamper_mesh_check(void)
{
    bool pattern = (trng_u32() & 1u) != 0u;
    gpio_write(PIN_TAMPER_MESH_DRIVE, pattern);
    /* small settling delay would be added here on hardware */
    return gpio_read(PIN_TAMPER_MESH_SENSE) == pattern;
}

bool tamper_lid_closed(void)
{
    return gpio_read(PIN_TAMPER_LID) == false; /* closed lid holds the line low */
}

void tamper_poll(void)
{
    if (!tamper_lid_closed() || !tamper_mesh_check()) {
        g_tamper_latched = true;
        wipe_volatile_secrets();
        log_event("tamper_detected_fail_closed");
    }
}

bool tamper_latched(void)
{
    return g_tamper_latched;
}

/* ---------- 4. Integrity and anti-rollback checks ---------- */
typedef struct {
    uint32_t version;
    uint8_t  digest[32];
    uint8_t  signature[64];   /* ECDSA P-256 r||s (ATECC608B verifies P-256, not Ed25519) */
} signed_manifest_t;

bool manifest_digest_matches(const signed_manifest_t *m, const uint8_t *data, uint32_t len)
{
    uint8_t d[32];
    sha256(data, len, d);
    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= (uint8_t)(d[i] ^ m->digest[i]);
    return diff == 0;
}

bool anti_rollback_ok(uint32_t image_version, uint8_t counter_id)
{
    uint32_t floor = 0;
    if (!atecc_counter_read(counter_id, &floor)) return false; /* fail closed */
    return image_version >= floor;
}

bool verify_signed_blob(const signed_manifest_t *m, const uint8_t *data, uint32_t len,
                        const uint8_t publisher_pub[64], uint8_t counter_id)
{
    if (tamper_latched()) return false;
    if (!manifest_digest_matches(m, data, len)) return false;
    if (!atecc_verify_p256(publisher_pub, m->digest, m->signature)) return false;
    if (!anti_rollback_ok(m->version, counter_id)) return false;
    return true;
}

/* ---------- 5. Startup gate ---------- */
bool startup_security_gate(void)
{
    if (!secure_boot_is_enforced()) {
        log_event("warning_secure_boot_not_enforced_dev_board");
#ifdef PHASE1_DEV_BUILD
        /* allowed only on development boards */
#else
        return false;
#endif
    }
    tamper_poll();
    return !tamper_latched();
}

/* Host tests for the Phase-1 defensive firmware core.
 * Author attribution: Sasha Toth reference architecture.
 */
#include "phase1_security.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool phase1_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
bool phase1_verify_p256(const uint8_t pub[64], const uint8_t digest[32], const uint8_t sig[64]);

static int failures = 0;
static int checks = 0;
static uint32_t g_floor = 2;
static bool g_counter_ok = true;

static bool counter_read(uint8_t id, uint32_t *value)
{
    (void)id;
    if (!g_counter_ok) return false;
    *value = g_floor;
    return true;
}

static uint8_t *read_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(2); }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = malloc((size_t)n);
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) { exit(2); }
    fclose(f);
    *len = (size_t)n;
    return buf;
}

static void expect(const char *name, phase1_status_t got, phase1_status_t want)
{
    checks++;
    if (got != want) {
        failures++;
        printf("FAIL %s got %d want %d\n", name, (int)got, (int)want);
    } else {
        printf("PASS %s\n", name);
    }
}

static void expect_true(const char *name, bool cond)
{
    checks++;
    if (!cond) {
        failures++;
        printf("FAIL %s\n", name);
    } else {
        printf("PASS %s\n", name);
    }
}

int main(void)
{
    size_t pub_len, payload_len, good_len, bad_len, wrong_len, old_len;
    uint8_t *pub = read_file("firmware/build/vector_pub.bin", &pub_len);
    uint8_t *payload = read_file("firmware/build/vector_payload.bin", &payload_len);
    uint8_t *good = read_file("firmware/build/vector_good.bin", &good_len);
    uint8_t *bad = read_file("firmware/build/vector_bad_sig.bin", &bad_len);
    uint8_t *wrong = read_file("firmware/build/vector_wrong_key.bin", &wrong_len);
    uint8_t *old = read_file("firmware/build/vector_old.bin", &old_len);
    phase1_crypto_t crypto = { phase1_sha256, phase1_verify_p256, counter_read };

    expect_true("public key is 64 bytes", pub_len == 64);
    expect_true("manifest is 108 bytes", good_len == PHASE1_MANIFEST_LEN);

    expect("valid manifest accepted",
           phase1_verify_manifest(&crypto, pub, good, good_len, payload, payload_len, 0, false),
           PHASE1_OK);
    expect("tampered signature rejected",
           phase1_verify_manifest(&crypto, pub, bad, bad_len, payload, payload_len, 0, false),
           PHASE1_ERR_SIGNATURE);
    expect("signature from another key rejected",
           phase1_verify_manifest(&crypto, pub, wrong, wrong_len, payload, payload_len, 0, false),
           PHASE1_ERR_SIGNATURE);
    expect("older version rejected by anti-rollback",
           phase1_verify_manifest(&crypto, pub, old, old_len, payload, payload_len, 0, false),
           PHASE1_ERR_ROLLBACK);
    expect("tamper latch blocks verification",
           phase1_verify_manifest(&crypto, pub, good, good_len, payload, payload_len, 0, true),
           PHASE1_ERR_TAMPER);

    g_counter_ok = false;
    expect("counter read failure fails closed",
           phase1_verify_manifest(&crypto, pub, good, good_len, payload, payload_len, 0, false),
           PHASE1_ERR_COUNTER);
    g_counter_ok = true;

    payload[0] ^= 0x01;
    expect("modified payload rejected",
           phase1_verify_manifest(&crypto, pub, good, good_len, payload, payload_len, 0, false),
           PHASE1_ERR_DIGEST);
    payload[0] ^= 0x01;

    expect("truncated manifest rejected",
           phase1_verify_manifest(&crypto, pub, good, good_len - 1, payload, payload_len, 0, false),
           PHASE1_ERR_FORMAT);

    phase1_tamper_t tamper;
    uint8_t secret[16];
    memset(secret, 0xA5, sizeof secret);
    phase1_tamper_init(&tamper);
    phase1_tamper_arm_mesh(&tamper, 1);
    expect_true("closed lid and matching mesh stay clear",
                phase1_tamper_poll(&tamper, true, true, secret, sizeof secret));
    expect_true("secret retained while clear", secret[0] == 0xA5);

    phase1_tamper_arm_mesh(&tamper, 0);
    expect_true("open lid latches tamper",
                !phase1_tamper_poll(&tamper, false, false, secret, sizeof secret));
    expect_true("secret wiped on tamper", secret[0] == 0 && secret[15] == 0);
    expect_true("release refused after tamper", !phase1_release_allowed(&tamper, true));

    phase1_tamper_init(&tamper);
    memset(secret, 0x5A, sizeof secret);
    phase1_tamper_arm_mesh(&tamper, 1);
    expect_true("mesh mismatch latches tamper",
                !phase1_tamper_poll(&tamper, true, false, secret, sizeof secret));
    expect_true("secret wiped on mesh mismatch", secret[0] == 0);

    phase1_tamper_init(&tamper);
    expect_true("unarmed mesh fails closed",
                !phase1_tamper_poll(&tamper, true, false, secret, sizeof secret));

    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}

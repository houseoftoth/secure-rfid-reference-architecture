/*
 * ECDSA P-256 verification using Mbed TLS (Apache-2.0 OR GPL-2.0-or-later).
 * Input encodings match ATECC608B: public key X||Y, signature r||s.
 * Author attribution: Sasha Toth reference architecture.
 */
#include "phase1_security.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/sha256.h"
#include <string.h>

bool phase1_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    return mbedtls_sha256(data, len, out, 0) == 0;
}

bool phase1_verify_p256(const uint8_t pub[64], const uint8_t digest[32], const uint8_t sig[64])
{
    mbedtls_ecp_group grp;
    mbedtls_ecp_point q;
    mbedtls_mpi r, s;
    int rc;
    uint8_t uncompressed[65];

    uncompressed[0] = 0x04;
    memcpy(uncompressed + 1, pub, 64);

    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&q);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);

    rc = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
    if (rc == 0) {
        rc = mbedtls_ecp_point_read_binary(&grp, &q, uncompressed, sizeof uncompressed);
    }
    if (rc == 0) {
        rc = mbedtls_ecp_check_pubkey(&grp, &q);
    }
    if (rc == 0) {
        rc = mbedtls_mpi_read_binary(&r, sig, 32);
    }
    if (rc == 0) {
        rc = mbedtls_mpi_read_binary(&s, sig + 32, 32);
    }
    if (rc == 0) {
        rc = mbedtls_ecdsa_verify(&grp, digest, 32, &q, &r, &s);
    }

    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&s);
    mbedtls_ecp_point_free(&q);
    mbedtls_ecp_group_free(&grp);
    phase1_secure_zero(uncompressed, sizeof uncompressed);
    return rc == 0;
}

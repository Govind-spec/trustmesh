// DICE layering on the device. Must match src/trustmesh/dice.py and pki.py byte for byte.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "mbedtls/pk.h"
#include "mbedtls/x509_crt.h"

#define TM_HASH 32
#define TM_UEID 17
#define TM_VENDOR "TrustMesh Labs"
#define TM_MODEL "TM-ESP32-C3"

typedef struct {
    const char *version;
    uint32_t svn;
    uint8_t fwid[TM_HASH];
    bool not_secure;  // secure boot is off
    bool debug;       // a debug port is open
} tm_tcb_t;

typedef struct {
    mbedtls_pk_context alias;  // TLS client key and evidence key, valid for this firmware only
    uint8_t ueid[TM_UEID];
    uint8_t alias_fingerprint[TM_HASH];
    mbedtls_x509_crt chain;  // Alias certificate, then DeviceID certificate
} tm_identity_t;

// mbedTLS-style random callback, supplied by the platform.
typedef int (*tm_rng_t)(void *ctx, unsigned char *out, size_t len);

void tm_sha256(uint8_t out[TM_HASH], const uint8_t *data, size_t len);
int tm_hmac(const uint8_t key[TM_HASH], const uint8_t *data, size_t len, uint8_t out[TM_HASH]);

// Encode TcbInfo as DER. Returns the length, or 0 when it does not fit.
size_t tm_tcb_encode(const tm_tcb_t *tcb, uint8_t *out, size_t cap);

// CDI_0 -> DeviceID and Alias keys, Alias certificate and chain. Wipes `cdi0` and the DeviceID key
// before it returns: the application must never be able to certify another firmware hash.
int tm_identity_create(uint8_t cdi0[TM_HASH], const tm_tcb_t *tcb, const uint8_t *device_cert,
                       size_t device_cert_len, tm_rng_t rng, tm_identity_t *id);

// TLS 1.3 client with the DICE identity. Uses mbedTLS directly: esp-tls parses client certificates without
// an extension callback, so it silently drops the Alias certificate (its DICE extension is critical).
#pragma once
#include "mbedtls/net_sockets.h"
#include "mbedtls/ssl.h"
#include "tm_dice.h"

typedef struct {
    mbedtls_net_context net;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt ca;
} tm_tls_t;

// Connect and authenticate the gateway against `ca`, the only trust anchor. Returns 0 or an mbedTLS error.
// Call tm_tls_close() in both cases.
int tm_tls_connect(tm_tls_t *t, const char *host, uint16_t port, const uint8_t *ca, size_t ca_len, tm_identity_t *id);
bool tm_tls_write(tm_tls_t *t, const uint8_t *data, size_t len);
bool tm_tls_read(tm_tls_t *t, uint8_t *data, size_t len);  // exactly `len` bytes
bool tm_tls_readable(tm_tls_t *t, int timeout_ms);
void tm_tls_close(tm_tls_t *t);

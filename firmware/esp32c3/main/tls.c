#include "tls.h"

#include <stdio.h>
#include <sys/select.h>

#include "platform.h"
#include "psa/crypto.h"

#define GATEWAY_NAME "trustmesh-gateway"
#define TIMEOUT_MS 10000

int tm_tls_connect(tm_tls_t *t, const char *host, uint16_t port, const uint8_t *ca, size_t ca_len, tm_identity_t *id)
{
    static const char *alpn[] = {"trustmesh/1", NULL};
    char service[6];
    int ret;
    mbedtls_net_init(&t->net);
    mbedtls_ssl_init(&t->ssl);
    mbedtls_ssl_config_init(&t->conf);
    mbedtls_x509_crt_init(&t->ca);
    snprintf(service, sizeof service, "%u", port);

    if (psa_crypto_init() != PSA_SUCCESS) {
        return MBEDTLS_ERR_SSL_HW_ACCEL_FAILED;
    }
    if ((ret = mbedtls_x509_crt_parse_der(&t->ca, ca, ca_len)) != 0 ||
        (ret = mbedtls_ssl_config_defaults(&t->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                           MBEDTLS_SSL_PRESET_DEFAULT)) != 0) {
        return ret;
    }
    mbedtls_ssl_conf_min_tls_version(&t->conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_max_tls_version(&t->conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_authmode(&t->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&t->conf, &t->ca, NULL);
    mbedtls_ssl_conf_rng(&t->conf, tm_random, NULL);
    mbedtls_ssl_conf_read_timeout(&t->conf, TIMEOUT_MS);
    if ((ret = mbedtls_ssl_conf_alpn_protocols(&t->conf, alpn)) != 0 ||
        (ret = mbedtls_ssl_conf_own_cert(&t->conf, &id->chain, &id->alias)) != 0 ||
        (ret = mbedtls_ssl_setup(&t->ssl, &t->conf)) != 0 ||
        (ret = mbedtls_ssl_set_hostname(&t->ssl, GATEWAY_NAME)) != 0 ||
        (ret = mbedtls_net_connect(&t->net, host, service, MBEDTLS_NET_PROTO_TCP)) != 0) {
        return ret;
    }
    mbedtls_ssl_set_bio(&t->ssl, &t->net, mbedtls_net_send, NULL, mbedtls_net_recv_timeout);
    do {
        ret = mbedtls_ssl_handshake(&t->ssl);
    } while (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE);
    if (ret == 0 && mbedtls_ssl_get_alpn_protocol(&t->ssl) == NULL) {
        ret = MBEDTLS_ERR_SSL_NO_APPLICATION_PROTOCOL;
    }
    return ret;
}

static bool again(int ret)
{
    return ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE ||
           ret == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET;
}

bool tm_tls_write(tm_tls_t *t, const uint8_t *data, size_t len)
{
    while (len > 0) {
        int n = mbedtls_ssl_write(&t->ssl, data, len);
        if (again(n)) {
            continue;
        }
        if (n <= 0) {
            return false;
        }
        data += n;
        len -= n;
    }
    return true;
}

bool tm_tls_read(tm_tls_t *t, uint8_t *data, size_t len)
{
    while (len > 0) {
        int n = mbedtls_ssl_read(&t->ssl, data, len);
        if (again(n)) {
            continue;
        }
        if (n <= 0) {
            return false;
        }
        data += n;
        len -= n;
    }
    return true;
}

bool tm_tls_readable(tm_tls_t *t, int timeout_ms)
{
    if (mbedtls_ssl_check_pending(&t->ssl)) {
        return true;
    }
    fd_set readable;
    FD_ZERO(&readable);
    FD_SET(t->net.fd, &readable);
    struct timeval wait = {.tv_sec = timeout_ms / 1000, .tv_usec = timeout_ms % 1000 * 1000};
    return select(t->net.fd + 1, &readable, NULL, NULL, &wait) > 0;
}

void tm_tls_close(tm_tls_t *t)
{
    mbedtls_ssl_close_notify(&t->ssl);
    mbedtls_net_free(&t->net);
    mbedtls_ssl_free(&t->ssl);
    mbedtls_ssl_config_free(&t->conf);
    mbedtls_x509_crt_free(&t->ca);
}

#include "tm_dice.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mbedtls/bignum.h"
#include "mbedtls/ecp.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/oid.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"
#include "mbedtls/x509_crt.h"

#define CHECK(call)          \
    do {                     \
        if ((ret = (call)) != 0) { \
            goto cleanup;    \
        }                    \
    } while (0)

static const uint8_t OID_SHA256[] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01};
static const char OID_TCB_INFO[] = "\x67\x81\x05\x05\x04\x01";  // 2.23.133.5.4.1

void tm_sha256(uint8_t out[TM_HASH], const uint8_t *data, size_t len) { mbedtls_sha256(data, len, out, 0); }

int tm_hmac(const uint8_t key[TM_HASH], const uint8_t *data, size_t len, uint8_t out[TM_HASH])
{
    return mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, TM_HASH, data, len, out);
}

// --- TcbInfo ---------------------------------------------------------------------------------------

typedef struct {
    uint8_t *buf;
    size_t cap, len;
    bool overflow;
} der_t;

static void der_put(der_t *d, uint8_t tag, const void *content, size_t len)
{
    size_t head = len < 0x80 ? 2 : 3;
    if (d->overflow || len > 0xff || d->cap - d->len < head + len) {
        d->overflow = true;
        return;
    }
    d->buf[d->len++] = tag;
    if (len >= 0x80) {
        d->buf[d->len++] = 0x81;
    }
    d->buf[d->len++] = (uint8_t)len;
    memcpy(d->buf + d->len, content, len);
    d->len += len;
}

static void der_uint(der_t *d, uint8_t tag, uint32_t value)
{
    uint8_t bytes[5] = {0, value >> 24, value >> 16, value >> 8, value};
    size_t skip = 0;
    while (skip < 4 && bytes[skip] == 0 && !(bytes[skip + 1] & 0x80)) {
        skip++;
    }
    der_put(d, tag, bytes + skip, sizeof bytes - skip);
}

size_t tm_tcb_encode(const tm_tcb_t *tcb, uint8_t *out, size_t cap)
{
    uint8_t inner[64], list[64], body[224];
    der_t d = {.buf = inner, .cap = sizeof inner};
    memcpy(inner, OID_SHA256, sizeof OID_SHA256);
    d.len = sizeof OID_SHA256;
    der_put(&d, 0x04, tcb->fwid, TM_HASH);
    der_t l = {.buf = list, .cap = sizeof list, .overflow = d.overflow};
    der_put(&l, 0x30, inner, d.len);

    // DICE OperationalFlags: bit 1 notSecure, bit 3 debug
    uint8_t flags[2] = {tcb->debug ? 4 : 6, (tcb->not_secure ? 0x40 : 0) | (tcb->debug ? 0x10 : 0)};
    bool any = tcb->debug || tcb->not_secure;
    static const uint8_t none = 0;

    der_t b = {.buf = body, .cap = sizeof body, .overflow = l.overflow};
    der_put(&b, 0x80, TM_VENDOR, strlen(TM_VENDOR));
    der_put(&b, 0x81, TM_MODEL, strlen(TM_MODEL));
    der_put(&b, 0x82, tcb->version, strlen(tcb->version));
    der_uint(&b, 0x83, tcb->svn);
    der_uint(&b, 0x84, 1);  // layer
    der_put(&b, 0xa6, list, l.len);
    der_put(&b, 0x87, any ? flags : &none, any ? 2 : 1);

    der_t o = {.buf = out, .cap = cap, .overflow = b.overflow};
    der_put(&o, 0x30, body, b.len);
    return o.overflow ? 0 : o.len;
}

// --- keys ------------------------------------------------------------------------------------------

// HKDF to 48 bytes, then FIPS 186-5 A.2.1: d = (c mod (n-1)) + 1
static int derive_key(const uint8_t secret[TM_HASH], const char *label, mbedtls_pk_context *pk, tm_rng_t rng)
{
    static const char salt[] = "TrustMesh-DICE-v1";
    uint8_t okm[48];
    int ret;
    mbedtls_mpi c, n1;
    mbedtls_mpi_init(&c);
    mbedtls_mpi_init(&n1);
    CHECK(mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), (const uint8_t *)salt, strlen(salt), secret,
                       TM_HASH, (const uint8_t *)label, strlen(label), okm, sizeof okm));
    CHECK(mbedtls_pk_setup(pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)));
    mbedtls_ecp_keypair *ec = mbedtls_pk_ec(*pk);
    CHECK(mbedtls_ecp_group_load(&ec->MBEDTLS_PRIVATE(grp), MBEDTLS_ECP_DP_SECP256R1));
    CHECK(mbedtls_mpi_sub_int(&n1, &ec->MBEDTLS_PRIVATE(grp).N, 1));
    CHECK(mbedtls_mpi_read_binary(&c, okm, sizeof okm));
    CHECK(mbedtls_mpi_mod_mpi(&ec->MBEDTLS_PRIVATE(d), &c, &n1));
    CHECK(mbedtls_mpi_add_int(&ec->MBEDTLS_PRIVATE(d), &ec->MBEDTLS_PRIVATE(d), 1));
    CHECK(mbedtls_ecp_mul(&ec->MBEDTLS_PRIVATE(grp), &ec->MBEDTLS_PRIVATE(Q), &ec->MBEDTLS_PRIVATE(d),
                          &ec->MBEDTLS_PRIVATE(grp).G, rng, NULL));
cleanup:
    mbedtls_mpi_free(&c);
    mbedtls_mpi_free(&n1);
    mbedtls_platform_zeroize(okm, sizeof okm);
    return ret;
}

// SHA-256 of the DER SubjectPublicKeyInfo
static int fingerprint(mbedtls_pk_context *pk, uint8_t out[TM_HASH])
{
    uint8_t der[128];
    int len = mbedtls_pk_write_pubkey_der(pk, der, sizeof der);
    if (len < 0) {
        return len;
    }
    tm_sha256(out, der + sizeof der - len, len);  // mbedTLS writes at the end of the buffer
    return 0;
}

// --- certificate -----------------------------------------------------------------------------------

// mbedTLS rejects critical extensions that it does not know. Accept exactly one: our own TcbInfo.
static int allow_tcb_info(void *ctx, const mbedtls_x509_crt *crt, const mbedtls_x509_buf *oid, int critical,
                          const unsigned char *p, const unsigned char *end)
{
    (void)ctx, (void)crt, (void)critical, (void)p, (void)end;
    bool known = oid->len == sizeof OID_TCB_INFO - 1 && memcmp(oid->p, OID_TCB_INFO, oid->len) == 0;
    return known ? 0 : MBEDTLS_ERR_X509_INVALID_EXTENSIONS;
}

static int write_alias_cert(mbedtls_pk_context *device, tm_identity_t *id,
                            const uint8_t *tcb_der, size_t tcb_len, uint8_t *out, size_t cap, tm_rng_t rng)
{
    char hex[2 * TM_UEID + 1], subject[96], issuer[96];
    uint8_t serial[16];
    int ret;
    for (int i = 0; i < TM_UEID; i++) {
        snprintf(hex + 2 * i, 3, "%02x", id->ueid[i]);
    }
    snprintf(subject, sizeof subject, "O=%s,CN=alias-%s", TM_VENDOR, hex);
    snprintf(issuer, sizeof issuer, "O=%s,CN=dev-%s", TM_VENDOR, hex);

    mbedtls_x509write_cert crt;
    mbedtls_x509write_crt_init(&crt);
    mbedtls_asn1_sequence usage = {
        .buf = {.tag = MBEDTLS_ASN1_OID,
                .len = MBEDTLS_OID_SIZE(MBEDTLS_OID_CLIENT_AUTH),
                .p = (uint8_t *)MBEDTLS_OID_CLIENT_AUTH},
    };
    CHECK(rng(NULL, serial, sizeof serial));
    serial[0] = (serial[0] & 0x7f) | 0x40;  // positive, and never shortened by leading zeros
    mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&crt, &id->alias);
    mbedtls_x509write_crt_set_issuer_key(&crt, device);
    CHECK(mbedtls_x509write_crt_set_serial_raw(&crt, serial, sizeof serial));
    CHECK(mbedtls_x509write_crt_set_subject_name(&crt, subject));
    CHECK(mbedtls_x509write_crt_set_issuer_name(&crt, issuer));
    CHECK(mbedtls_x509write_crt_set_validity(&crt, "20250101000000", "99991231235959"));
    CHECK(mbedtls_x509write_crt_set_basic_constraints(&crt, 0, -1));
    CHECK(mbedtls_x509write_crt_set_key_usage(&crt, MBEDTLS_X509_KU_DIGITAL_SIGNATURE));
    CHECK(mbedtls_x509write_crt_set_ext_key_usage(&crt, &usage));
    CHECK(mbedtls_x509write_crt_set_subject_key_identifier(&crt));
    CHECK(mbedtls_x509write_crt_set_authority_key_identifier(&crt));
    CHECK(mbedtls_x509write_crt_set_extension(&crt, OID_TCB_INFO, sizeof OID_TCB_INFO - 1, 1, tcb_der, tcb_len));
    ret = mbedtls_x509write_crt_der(&crt, out, cap, rng, NULL);  // length, written at the end of `out`
cleanup:
    mbedtls_x509write_crt_free(&crt);
    return ret;
}

int tm_identity_create(uint8_t cdi0[TM_HASH], const tm_tcb_t *tcb, const uint8_t *device_cert,
                       size_t device_cert_len, tm_rng_t rng, tm_identity_t *id)
{
    uint8_t tcb_der[256], digest[TM_HASH], cdi1[TM_HASH];
    uint8_t *cert = NULL;
    int ret;
    mbedtls_pk_context device;
    mbedtls_pk_init(&device);
    memset(id, 0, sizeof *id);
    mbedtls_pk_init(&id->alias);
    mbedtls_x509_crt_init(&id->chain);

    size_t tcb_len = tm_tcb_encode(tcb, tcb_der, sizeof tcb_der);
    if (tcb_len == 0) {
        ret = MBEDTLS_ERR_X509_BUFFER_TOO_SMALL;
        goto cleanup;
    }
    tm_sha256(digest, tcb_der, tcb_len);
    CHECK(tm_hmac(cdi0, digest, sizeof digest, cdi1));
    CHECK(derive_key(cdi0, "device-id", &device, rng));
    CHECK(derive_key(cdi1, "alias", &id->alias, rng));

    CHECK(fingerprint(&device, digest));
    id->ueid[0] = 0x01;
    memcpy(id->ueid + 1, digest, TM_UEID - 1);
    CHECK(fingerprint(&id->alias, id->alias_fingerprint));

    const size_t cap = 1024;
    if ((cert = malloc(cap)) == NULL) {
        ret = MBEDTLS_ERR_X509_ALLOC_FAILED;
        goto cleanup;
    }
    ret = write_alias_cert(&device, id, tcb_der, tcb_len, cert, cap, rng);
    if (ret < 0) {
        goto cleanup;
    }
    CHECK(mbedtls_x509_crt_parse_der_with_ext_cb(&id->chain, cert + cap - ret, ret, 1, allow_tcb_info, NULL));
    ret = mbedtls_x509_crt_parse_der(&id->chain, device_cert, device_cert_len);
cleanup:
    free(cert);
    mbedtls_pk_free(&device);  // zeroizes the private key
    mbedtls_platform_zeroize(cdi0, TM_HASH);
    mbedtls_platform_zeroize(cdi1, sizeof cdi1);
    return ret;
}

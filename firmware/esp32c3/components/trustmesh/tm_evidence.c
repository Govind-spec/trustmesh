#include "tm_evidence.h"

#include <string.h>

#include "mbedtls/ecdsa.h"
#include "mbedtls/sha256.h"

#define PART(literal) {literal, sizeof literal - 1}

void tm_hash_parts(uint8_t out[TM_HASH], const tm_part_t *parts, size_t count)
{
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    for (size_t i = 0; i < count; i++) {
        mbedtls_sha256_update(&ctx, parts[i].data, parts[i].len);
    }
    mbedtls_sha256_finish(&ctx, out);
    mbedtls_sha256_free(&ctx);
}

void tm_channel_binding(const uint8_t *gateway_cert, size_t cert_len, const uint8_t alias_fingerprint[TM_HASH],
                        const uint8_t *session, size_t session_len, uint8_t out[TM_HASH])
{
    uint8_t cert_hash[TM_HASH];
    tm_sha256(cert_hash, gateway_cert, cert_len);
    const tm_part_t parts[] = {
        PART("TrustMesh-binding-v1"), {cert_hash, TM_HASH}, {alias_fingerprint, TM_HASH}, {session, session_len}};
    tm_hash_parts(out, parts, 4);
}

void tm_continuity_genesis(const uint8_t *token, size_t len, uint8_t out[TM_HASH])
{
    const tm_part_t parts[] = {PART("TrustMesh-continuity-v1-genesis"), {token, len}};
    tm_hash_parts(out, parts, 2);
}

void tm_continuity_next(uint8_t head[TM_HASH], const uint8_t *nonce, size_t nonce_len, const uint8_t *evidence,
                        size_t evidence_len)
{
    uint8_t digest[TM_HASH];
    tm_sha256(digest, evidence, evidence_len);
    const tm_part_t parts[] = {
        PART("TrustMesh-continuity-v1"), {head, TM_HASH}, {nonce, nonce_len}, {digest, TM_HASH}};
    tm_hash_parts(head, parts, 4);
}

static void put_claims(tm_writer_t *w, const tm_claims_t *c, const tm_tcb_t *tcb, const tm_identity_t *id)
{
    tm_put_map(w, 15);  // keys in bytewise order of their encoding
    tm_put_int(w, 10), tm_put_bytes(w, c->nonce, c->nonce_len);
    tm_put_int(w, 256), tm_put_bytes(w, id->ueid, TM_UEID);
    tm_put_int(w, 259), tm_put_bytes(w, (const uint8_t *)TM_MODEL, strlen(TM_MODEL));
    tm_put_int(w, 261), tm_put_int(w, c->uptime);
    tm_put_int(w, 263), tm_put_int(w, tcb->debug ? 0 : 3);  // enabled, or permanently disabled by fuses
    tm_put_int(w, 265), tm_put_text(w, "tag:trustmesh.example,2026:evidence/v1");
    tm_put_int(w, 267), tm_put_int(w, c->boot_count);
    tm_put_int(w, 268), tm_put_bytes(w, c->boot_seed, TM_HASH);
    tm_put_int(w, 270), tm_put_text(w, c->software);
    tm_put_int(w, 271), tm_put_array(w, 1), tm_put_text(w, tcb->version);
    tm_put_int(w, -70001), tm_put_bytes(w, tcb->fwid, TM_HASH);
    tm_put_int(w, -70002), tm_put_bytes(w, c->binding, TM_HASH);
    tm_put_int(w, -70003), tm_put_bytes(w, c->continuity, TM_HASH);
    tm_put_int(w, -70004), tm_put_map(w, 3);
    tm_put_text(w, "fe"), tm_put_bool(w, c->flash_encryption);
    tm_put_text(w, "rb"), tm_put_int(w, c->rollback_counter);
    tm_put_text(w, "sb"), tm_put_bool(w, c->secure_boot);
    tm_put_int(w, -70005), tm_put_text(w, c->platform);
}

int tm_evidence_sign(const tm_claims_t *claims, const tm_tcb_t *tcb, tm_identity_t *id, tm_rng_t rng, uint8_t *out,
                     size_t cap)
{
    static uint8_t payload[768], signed_data[1024];
    uint8_t protected[64], hash[TM_HASH], signature[64];
    tm_writer_t p, h, s, o;

    tm_writer_init(&p, payload, sizeof payload);
    put_claims(&p, claims, tcb, id);

    tm_writer_init(&h, protected, sizeof protected);
    tm_put_map(&h, 3);
    tm_put_int(&h, 1), tm_put_int(&h, -7);  // ES256
    tm_put_int(&h, 3), tm_put_text(&h, "application/eat+cwt");
    tm_put_int(&h, 4), tm_put_bytes(&h, id->alias_fingerprint, 16);

    tm_writer_init(&s, signed_data, sizeof signed_data);  // RFC 9052 Sig_structure
    tm_put_array(&s, 4);
    tm_put_text(&s, "Signature1");
    tm_put_bytes(&s, protected, h.len);
    tm_put_bytes(&s, NULL, 0);
    tm_put_bytes(&s, payload, p.len);
    if (p.overflow || h.overflow || s.overflow) {
        return MBEDTLS_ERR_ECP_BUFFER_TOO_SMALL;
    }
    tm_sha256(hash, signed_data, s.len);

    mbedtls_ecp_keypair *ec = mbedtls_pk_ec(id->alias);
    mbedtls_mpi r, t;
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&t);
    int ret = mbedtls_ecdsa_sign_det_ext(&ec->MBEDTLS_PRIVATE(grp), &r, &t, &ec->MBEDTLS_PRIVATE(d), hash, sizeof hash,
                                         MBEDTLS_MD_SHA256, rng, NULL);
    if (ret == 0) {
        ret = mbedtls_mpi_write_binary(&r, signature, 32);
    }
    if (ret == 0) {
        ret = mbedtls_mpi_write_binary(&t, signature + 32, 32);
    }
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&t);
    if (ret != 0) {
        return ret;
    }
    tm_writer_init(&o, out, cap);
    tm_put_array(&o, 4);
    tm_put_bytes(&o, protected, h.len);
    tm_put_map(&o, 0);
    tm_put_bytes(&o, payload, p.len);
    tm_put_bytes(&o, signature, sizeof signature);
    return o.overflow ? MBEDTLS_ERR_ECP_BUFFER_TOO_SMALL : (int)o.len;
}

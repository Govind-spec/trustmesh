// Attestation evidence (EAT in COSE_Sign1). Must match src/trustmesh/evidence.py and cose.py.
#pragma once
#include "tm_cbor.h"
#include "tm_dice.h"

typedef struct {
    const uint8_t *nonce;
    size_t nonce_len;
    uint32_t uptime;
    uint32_t boot_count;
    uint8_t boot_seed[TM_HASH];
    const char *software;
    const char *platform;
    const uint8_t *continuity;
    uint8_t binding[TM_HASH];
    bool secure_boot, flash_encryption;
    uint32_t rollback_counter;
} tm_claims_t;

// SHA-256 over the parts, in order. Pairs of (pointer, length).
typedef struct {
    const void *data;
    size_t len;
} tm_part_t;
void tm_hash_parts(uint8_t out[TM_HASH], const tm_part_t *parts, size_t count);

void tm_channel_binding(const uint8_t *gateway_cert, size_t cert_len, const uint8_t alias_fingerprint[TM_HASH],
                        const uint8_t *session, size_t session_len, uint8_t out[TM_HASH]);
void tm_continuity_genesis(const uint8_t *token, size_t len, uint8_t out[TM_HASH]);
void tm_continuity_next(uint8_t head[TM_HASH], const uint8_t *nonce, size_t nonce_len, const uint8_t *evidence,
                        size_t evidence_len);

// Build and sign the evidence. Returns the length, or a negative mbedTLS error.
int tm_evidence_sign(const tm_claims_t *claims, const tm_tcb_t *tcb, tm_identity_t *id, tm_rng_t rng, uint8_t *out,
                     size_t cap);

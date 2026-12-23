// TrustMesh device firmware for ESP32-C3.
//
// It speaks the same protocol as the Python simulator to the same gateway: TLS 1.3 with a DICE identity,
// then attestation, then telemetry. See docs/attestation-tiers.md for what this does and does not prove.

#include <math.h>
#include <string.h>

#include "esp_check.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "network.h"
#include "platform.h"
#include "tls.h"
#include "tm_evidence.h"

enum {  // src/trustmesh/wire.py
    MSG_HELLO = 1, MSG_CHALLENGE, MSG_EVIDENCE, MSG_RESULT, MSG_RESULT_ACK, MSG_TELEMETRY, MSG_ACK, MSG_REQUEST,
    MSG_COMMAND, MSG_COMMAND_DONE, MSG_FW_OFFER, MSG_FW_PULL, MSG_FW_CHUNK, MSG_FW_STATUS, MSG_ERROR,
};

#define TELEMETRY_SECONDS 3
static const char *TAG = "trustmesh";

static tm_settings_t s_settings;
static tm_tcb_t s_tcb;
static tm_identity_t s_identity;
static uint8_t s_boot_seed[TM_HASH];
static uint8_t s_rx[4096], s_tx[2048], s_evidence[1280];

typedef struct {
    tm_tls_t tls;
    uint8_t nonce[64];
    size_t nonce_len, evidence_len;
    bool attested;
    uint32_t next_id;
} session_t;

// --- framing ---------------------------------------------------------------------------------------

// Start a message in s_tx, after room for the 4-byte length.
static tm_writer_t begin(int type, size_t fields)
{
    tm_writer_t w;
    tm_writer_init(&w, s_tx + 4, sizeof s_tx - 4);
    tm_put_array(&w, 2);
    tm_put_int(&w, type);
    tm_put_map(&w, fields);
    return w;
}

static bool finish(session_t *c, const tm_writer_t *w)
{
    if (w->overflow) {
        ESP_LOGE(TAG, "message too large");
        return false;
    }
    for (int i = 0; i < 4; i++) {
        s_tx[i] = (uint8_t)(w->len >> (24 - 8 * i));
    }
    return tm_tls_write(&c->tls, s_tx, w->len + 4);
}

// --- messages --------------------------------------------------------------------------------------

static bool send_hello(session_t *c)
{
    tm_writer_t w = begin(MSG_HELLO, s_settings.token_len ? 2 : 1);
    if (s_settings.token_len) {
        tm_put_text(&w, "token"), tm_put_bytes(&w, s_settings.token, s_settings.token_len);
    }
    tm_put_text(&w, "device_cert"), tm_put_bytes(&w, s_settings.device_cert, s_settings.device_cert_len);
    return finish(c, &w);
}

static bool on_challenge(session_t *c, tm_reader_t body)
{
    tm_item_t nonce, session;
    if (!tm_find(body, "nonce", TM_BYTES, &nonce) || nonce.value > sizeof c->nonce ||
        !tm_find(body, "session", TM_BYTES, &session)) {
        return false;
    }
    if (s_settings.token_len) {  // the gateway accepted the token: both sides start the chain from it
        tm_continuity_genesis(s_settings.token, s_settings.token_len, s_settings.continuity);
        ESP_ERROR_CHECK(tm_settings_enrolled(&s_settings));
    }
    memcpy(c->nonce, nonce.data, nonce.value);
    c->nonce_len = nonce.value;

    tm_claims_t claims = {
        .nonce = c->nonce,
        .nonce_len = c->nonce_len,
        .uptime = esp_timer_get_time() / 1000000,
        .boot_count = s_settings.boot_count,
        .software = "temperature-sensor",
        .platform = TM_PLATFORM,
        .continuity = s_settings.continuity,
        .secure_boot = !s_tcb.not_secure,
        .flash_encryption = tm_flash_encrypted(),
        .rollback_counter = tm_rollback_counter(),
    };
    memcpy(claims.boot_seed, s_boot_seed, sizeof s_boot_seed);
    const mbedtls_x509_crt *gateway = mbedtls_ssl_get_peer_cert(&c->tls.ssl);
    tm_channel_binding(gateway->raw.p, gateway->raw.len, s_identity.alias_fingerprint, session.data, session.value,
                       claims.binding);

    int64_t started = esp_timer_get_time();
    int len = tm_evidence_sign(&claims, &s_tcb, &s_identity, tm_random, s_evidence, sizeof s_evidence);
    if (len < 0) {
        ESP_LOGE(TAG, "signing failed: -0x%04x", -len);
        return false;
    }
    ESP_LOGI(TAG, "evidence: %d bytes in %lld ms", len, (esp_timer_get_time() - started) / 1000);
    c->evidence_len = len;
    tm_writer_t w = begin(MSG_EVIDENCE, 1);
    tm_put_text(&w, "evidence"), tm_put_bytes(&w, s_evidence, len);
    return finish(c, &w);
}

static bool on_result(session_t *c, tm_reader_t body)
{
    tm_item_t state, score, advance;
    if (!tm_find(body, "state", TM_TEXT, &state) || !tm_find(body, "score", TM_UINT, &score) ||
        !tm_find(body, "advance", TM_SIMPLE, &advance)) {
        return false;
    }
    ESP_LOGI(TAG, "verdict: %.*s, score %llu", (int)state.value, (const char *)state.data, score.value);
    c->attested = true;
    if (advance.value != TM_TRUE) {
        return true;
    }
    tm_continuity_next(s_settings.continuity, c->nonce, c->nonce_len, s_evidence, c->evidence_len);
    ESP_ERROR_CHECK(tm_settings_save_continuity(&s_settings));  // store first, acknowledge second
    tm_writer_t w = begin(MSG_RESULT_ACK, 0);
    return finish(c, &w);
}

static bool refuse_update(session_t *c)
{
    tm_writer_t w = begin(MSG_FW_STATUS, 2);  // the gateway lists ESP32 images as reference values only
    tm_put_text(&w, "ok"), tm_put_bool(&w, false);
    tm_put_text(&w, "code"), tm_put_text(&w, "firmware.unsupported");
    return finish(c, &w);
}

static bool refuse_command(session_t *c, tm_reader_t body)
{
    tm_item_t id;
    if (!tm_find(body, "id", TM_UINT, &id)) {
        return false;
    }
    tm_writer_t w = begin(MSG_COMMAND_DONE, 2);  // a sensor has nothing to actuate
    tm_put_text(&w, "id"), tm_put_int(&w, id.value);
    tm_put_text(&w, "ok"), tm_put_bool(&w, false);
    return finish(c, &w);
}

static bool send_telemetry(session_t *c)
{
    double celsius = tm_temperature();
    if (!isfinite(celsius)) {  // a broken sensor must not look like an attack on the protocol
        ESP_LOGW(TAG, "no valid reading");
        return true;
    }
    tm_writer_t w = begin(MSG_TELEMETRY, 3);
    tm_put_text(&w, "id"), tm_put_int(&w, ++c->next_id);
    tm_put_text(&w, "data"), tm_put_map(&w, 1);
    tm_put_text(&w, "celsius"), tm_put_double(&w, celsius);
    tm_put_text(&w, "topic"), tm_put_text(&w, "env.temperature");
    return finish(c, &w);
}

static bool receive(session_t *c)
{
    uint8_t head[4];
    if (!tm_tls_read(&c->tls, head, sizeof head)) {
        return false;
    }
    uint32_t len = (uint32_t)head[0] << 24 | head[1] << 16 | head[2] << 8 | head[3];
    if (len == 0 || len > sizeof s_rx || !tm_tls_read(&c->tls, s_rx, len)) {
        return false;
    }
    tm_reader_t r = {s_rx, s_rx + len}, whole = r;
    tm_item_t array, type, text;
    if (!tm_skip(&whole) || whole.p != whole.end || !tm_next(&r, &array) || array.major != TM_ARRAY ||
        array.value != 2 || !tm_next(&r, &type) || type.major != TM_UINT) {
        ESP_LOGE(TAG, "malformed message");
        return false;
    }
    switch (type.value) {
    case MSG_CHALLENGE:
        return on_challenge(c, r);
    case MSG_RESULT:
        return on_result(c, r);
    case MSG_ACK:
        if (tm_find(r, "ok", TM_SIMPLE, &type) && type.value != TM_TRUE && tm_find(r, "code", TM_TEXT, &text)) {
            ESP_LOGW(TAG, "refused: %.*s", (int)text.value, (const char *)text.data);
        }
        return true;
    case MSG_FW_OFFER:
        return refuse_update(c);
    case MSG_COMMAND:
        return refuse_command(c, r);
    case MSG_ERROR:
        if (tm_find(r, "code", TM_TEXT, &text)) {
            ESP_LOGE(TAG, "gateway closed the session: %.*s", (int)text.value, (const char *)text.data);
        }
        return false;
    default:
        return false;
    }
}

// --- session ---------------------------------------------------------------------------------------

static void run_session(void)
{
    static session_t c;  // about 1 KB: not on the stack
    memset(&c, 0, sizeof c);
    int64_t started = esp_timer_get_time(), next = 0;
    int ret = tm_tls_connect(&c.tls, s_settings.host, s_settings.port, s_settings.mesh_ca, s_settings.mesh_ca_len,
                             &s_identity);
    if (ret != 0) {
        ESP_LOGE(TAG, "no trusted connection to %s:%u: -0x%04x", s_settings.host, s_settings.port, -ret);
        tm_tls_close(&c.tls);
        return;
    }
    ESP_LOGI(TAG, "%s in %lld ms", mbedtls_ssl_get_version(&c.tls.ssl), (esp_timer_get_time() - started) / 1000);
    bool ok = send_hello(&c);
    while (ok) {
        if (tm_tls_readable(&c.tls, 200)) {
            ok = receive(&c);
        }
        if (ok && c.attested && esp_timer_get_time() >= next) {
            ok = send_telemetry(&c);
            next = esp_timer_get_time() + TELEMETRY_SECONDS * 1000000LL;
        }
    }
    tm_tls_close(&c.tls);
}

void app_main(void)
{
    uint8_t cdi0[TM_HASH];
    ESP_ERROR_CHECK(tm_settings_load(&s_settings));
    ESP_ERROR_CHECK(tm_measure(&s_tcb));
    ESP_ERROR_CHECK(tm_derive_cdi0(cdi0));
    tm_random(NULL, s_boot_seed, sizeof s_boot_seed);
    int64_t started = esp_timer_get_time();
    int ret = tm_identity_create(cdi0, &s_tcb, s_settings.device_cert, s_settings.device_cert_len, tm_random, &s_identity);
    if (ret != 0) {
        ESP_LOGE(TAG, "identity: -0x%04x", -ret);
        return;
    }
    ESP_LOGI(TAG, "firmware %s, secure boot %s, debug port %s, boot %lu", s_tcb.version, s_tcb.not_secure ? "off" : "on",
             s_tcb.debug ? "open" : "closed", (unsigned long)s_settings.boot_count);
    ESP_LOG_BUFFER_HEX(TAG, s_tcb.fwid, TM_HASH);
    ESP_LOGI(TAG, "DICE identity in %lld ms", (esp_timer_get_time() - started) / 1000);
    ESP_ERROR_CHECK(tm_network_start(&s_settings));
    for (uint32_t delay = 1;; delay = delay < 30 ? delay * 2 : 30) {
        run_session();
        vTaskDelay(pdMS_TO_TICKS(delay * 1000));
    }
}

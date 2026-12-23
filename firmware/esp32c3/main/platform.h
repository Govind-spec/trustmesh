// Everything that touches the chip: fuses, measurement, storage, randomness and the sensor.
#pragma once
#include "esp_err.h"
#include "tm_dice.h"

typedef struct {
    char host[64];
    uint16_t port;
    char ssid[33], password[65];
    uint8_t *device_cert, *mesh_ca;  // DER
    size_t device_cert_len, mesh_ca_len;
    uint8_t token[32];  // present until the first evidence has been sent
    size_t token_len;
    uint8_t continuity[TM_HASH];
    uint32_t boot_count;
} tm_settings_t;

extern const char *const TM_PLATFORM;

int tm_random(void *ctx, unsigned char *out, size_t len);
esp_err_t tm_settings_load(tm_settings_t *s);        // also counts this boot
esp_err_t tm_settings_enrolled(tm_settings_t *s);    // token used: start the continuity chain
esp_err_t tm_settings_save_continuity(const tm_settings_t *s);
esp_err_t tm_measure(tm_tcb_t *tcb);                 // hash the running firmware, read the security fuses
esp_err_t tm_derive_cdi0(uint8_t cdi0[TM_HASH]);     // HMAC(UDS, H(boot loader))
uint32_t tm_rollback_counter(void);
bool tm_flash_encrypted(void);
double tm_temperature(void);

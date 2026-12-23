#include "platform.h"

#include <math.h>
#include <string.h>

#include "bootloader_common.h"
#include "esp_app_desc.h"
#include "esp_check.h"
#include "esp_efuse.h"
#include "esp_efuse_table.h"
#include "esp_flash.h"
#include "esp_flash_encrypt.h"
#include "esp_flash_partitions.h"
#include "esp_hmac.h"
#include "esp_image_format.h"
#include "esp_ota_ops.h"
#include "esp_random.h"
#include "esp_secure_boot.h"
#include "esp_timer.h"
#include "nvs_flash.h"
#if !CONFIG_TRUSTMESH_QEMU
#include "driver/temperature_sensor.h"
#endif

static const char *TAG = "platform";
static nvs_handle_t s_nvs;

#if CONFIG_TRUSTMESH_QEMU
const char *const TM_PLATFORM = "qemu-esp32c3";
#else
const char *const TM_PLATFORM = "esp32c3";
#endif

int tm_random(void *ctx, unsigned char *out, size_t len)
{
    (void)ctx;
    esp_fill_random(out, len);  // a true random source once Wi-Fi is running, or from the bootloader's seed
    return 0;
}

static esp_err_t load_blob(const char *key, uint8_t **data, size_t *len)
{
    ESP_RETURN_ON_ERROR(nvs_get_blob(s_nvs, key, NULL, len), TAG, "%s is missing: provision this device", key);
    *data = malloc(*len);
    ESP_RETURN_ON_FALSE(*data, ESP_ERR_NO_MEM, TAG, "memory");
    return nvs_get_blob(s_nvs, key, *data, len);
}

esp_err_t tm_settings_load(tm_settings_t *s)
{
    memset(s, 0, sizeof *s);
    ESP_RETURN_ON_ERROR(nvs_flash_init(), TAG, "nvs");
    ESP_RETURN_ON_ERROR(nvs_open("trustmesh", NVS_READWRITE, &s_nvs), TAG, "not provisioned");
    size_t len = sizeof s->host;
    ESP_RETURN_ON_ERROR(nvs_get_str(s_nvs, "host", s->host, &len), TAG, "host");
    ESP_RETURN_ON_ERROR(nvs_get_u16(s_nvs, "port", &s->port), TAG, "port");
    len = sizeof s->ssid;
    nvs_get_str(s_nvs, "ssid", s->ssid, &len);  // optional: empty on QEMU
    len = sizeof s->password;
    nvs_get_str(s_nvs, "password", s->password, &len);
    ESP_RETURN_ON_ERROR(load_blob("device_cert", &s->device_cert, &s->device_cert_len), TAG, "device_cert");
    ESP_RETURN_ON_ERROR(load_blob("mesh_ca", &s->mesh_ca, &s->mesh_ca_len), TAG, "mesh_ca");
    s->token_len = sizeof s->token;
    if (nvs_get_blob(s_nvs, "token", s->token, &s->token_len) != ESP_OK) {
        s->token_len = 0;
    }
    len = sizeof s->continuity;
    nvs_get_blob(s_nvs, "continuity", s->continuity, &len);
    nvs_get_u32(s_nvs, "boots", &s->boot_count);
    s->boot_count++;
    ESP_RETURN_ON_ERROR(nvs_set_u32(s_nvs, "boots", s->boot_count), TAG, "boots");
    return nvs_commit(s_nvs);
}

esp_err_t tm_settings_save_continuity(const tm_settings_t *s)
{
    ESP_RETURN_ON_ERROR(nvs_set_blob(s_nvs, "continuity", s->continuity, TM_HASH), TAG, "continuity");
    return nvs_commit(s_nvs);
}

esp_err_t tm_settings_enrolled(tm_settings_t *s)
{
    memset(s->token, 0, sizeof s->token);
    s->token_len = 0;
    nvs_erase_key(s_nvs, "token");
    return tm_settings_save_continuity(s);
}

esp_err_t tm_measure(tm_tcb_t *tcb)
{
    tcb->version = esp_app_get_description()->version;
    tcb->svn = CONFIG_TRUSTMESH_SECURITY_VERSION;
    tcb->not_secure = !esp_secure_boot_enabled();
    tcb->debug = !(esp_efuse_read_field_bit(ESP_EFUSE_DIS_PAD_JTAG) && esp_efuse_read_field_bit(ESP_EFUSE_DIS_USB_JTAG));
    // For an app partition this recomputes and checks the hash that the image carries at its end.
    return esp_partition_get_sha256(esp_ota_get_running_partition(), tcb->fwid);
}

esp_err_t tm_derive_cdi0(uint8_t cdi0[TM_HASH])
{
    uint8_t digest[TM_HASH];
    const esp_partition_pos_t bootloader = {
        .offset = CONFIG_BOOTLOADER_OFFSET_IN_FLASH,
        .size = CONFIG_PARTITION_TABLE_OFFSET - CONFIG_BOOTLOADER_OFFSET_IN_FLASH,
    };
    esp_image_metadata_t info;
    ESP_RETURN_ON_ERROR(esp_image_get_metadata(&bootloader, &info), TAG, "boot loader");
    // The 32-byte hash is the last part of the image. image_len covers it.
    ESP_RETURN_ON_ERROR(esp_flash_read_encrypted(NULL, bootloader.offset + info.image_len - TM_HASH, digest, TM_HASH), TAG,
                        "boot loader hash");
#if CONFIG_TRUSTMESH_UDS_EFUSE
    return esp_hmac_calculate(HMAC_KEY0, digest, sizeof digest, cdi0);
#else
    uint8_t uds[TM_HASH];
    size_t len = sizeof uds;
    ESP_RETURN_ON_ERROR(nvs_get_blob(s_nvs, "uds", uds, &len), TAG, "no device secret: provision this device");
    int ret = tm_hmac(uds, digest, sizeof digest, cdi0);
    memset(uds, 0, sizeof uds);
    return ret == 0 ? ESP_OK : ESP_FAIL;
#endif
}

uint32_t tm_rollback_counter(void) { return esp_efuse_read_secure_version(); }

bool tm_flash_encrypted(void) { return esp_flash_encryption_enabled(); }

double tm_temperature(void)
{
#if CONFIG_TRUSTMESH_QEMU
    return 21.0 + 2.0 * sin(esp_timer_get_time() / 60e6);  // synthetic: QEMU has no temperature sensor
#else
    static temperature_sensor_handle_t sensor;
    float celsius = NAN;
    if (sensor == NULL) {
        temperature_sensor_config_t config = TEMPERATURE_SENSOR_CONFIG_DEFAULT(-10, 80);
        ESP_ERROR_CHECK(temperature_sensor_install(&config, &sensor));
        ESP_ERROR_CHECK(temperature_sensor_enable(sensor));
    }
    temperature_sensor_get_celsius(sensor, &celsius);
    return celsius;
#endif
}

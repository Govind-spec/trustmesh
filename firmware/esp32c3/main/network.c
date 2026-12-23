#include "network.h"

#include <string.h>

#include "esp_check.h"
#include "esp_eth.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"

#define GOT_IP BIT0
static const char *TAG = "network";
static EventGroupHandle_t s_events;

static void on_ip(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    ESP_LOGI(TAG, "address " IPSTR, IP2STR(&((ip_event_got_ip_t *)data)->ip_info.ip));
    xEventGroupSetBits(s_events, GOT_IP);
}

#if CONFIG_ETH_USE_OPENETH
static esp_err_t link_start(const tm_settings_t *s)
{
    esp_netif_config_t config = ESP_NETIF_DEFAULT_ETH();
    esp_netif_t *netif = esp_netif_new(&config);
    eth_mac_config_t mac_config = ETH_MAC_DEFAULT_CONFIG();
    eth_phy_config_t phy_config = ETH_PHY_DEFAULT_CONFIG();
    phy_config.autonego_timeout_ms = 100;
    esp_eth_config_t eth = ETH_DEFAULT_CONFIG(esp_eth_mac_new_openeth(&mac_config), esp_eth_phy_new_dp83848(&phy_config));
    esp_eth_handle_t handle;
    ESP_RETURN_ON_ERROR(esp_eth_driver_install(&eth, &handle), TAG, "driver");
    ESP_RETURN_ON_ERROR(esp_netif_attach(netif, esp_eth_new_netif_glue(handle)), TAG, "attach");
    ESP_RETURN_ON_ERROR(esp_event_handler_register(IP_EVENT, IP_EVENT_ETH_GOT_IP, on_ip, NULL), TAG, "event");
    return esp_eth_start(handle);
}
#else
static void on_wifi(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (id == WIFI_EVENT_STA_START || id == WIFI_EVENT_STA_DISCONNECTED) {
        esp_wifi_connect();
    }
}

static esp_err_t link_start(const tm_settings_t *s)
{
    esp_netif_create_default_wifi_sta();
    wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    ESP_RETURN_ON_ERROR(esp_wifi_init(&init), TAG, "wifi");
    ESP_RETURN_ON_ERROR(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_wifi, NULL), TAG, "event");
    ESP_RETURN_ON_ERROR(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, on_ip, NULL), TAG, "event");
    wifi_config_t wifi = {.sta = {.threshold.authmode = WIFI_AUTH_WPA2_PSK}};
    strlcpy((char *)wifi.sta.ssid, s->ssid, sizeof wifi.sta.ssid);
    strlcpy((char *)wifi.sta.password, s->password, sizeof wifi.sta.password);
    ESP_RETURN_ON_ERROR(esp_wifi_set_storage(WIFI_STORAGE_RAM), TAG, "storage");
    ESP_RETURN_ON_ERROR(esp_wifi_set_mode(WIFI_MODE_STA), TAG, "mode");
    ESP_RETURN_ON_ERROR(esp_wifi_set_config(WIFI_IF_STA, &wifi), TAG, "config");
    return esp_wifi_start();
}
#endif

esp_err_t tm_network_start(const tm_settings_t *s)
{
    s_events = xEventGroupCreate();
    ESP_RETURN_ON_ERROR(esp_netif_init(), TAG, "netif");
    ESP_RETURN_ON_ERROR(esp_event_loop_create_default(), TAG, "events");
    ESP_RETURN_ON_ERROR(link_start(s), TAG, "link");
    xEventGroupWaitBits(s_events, GOT_IP, pdFALSE, pdTRUE, portMAX_DELAY);
    return ESP_OK;
}

idf_component_register(SRCS "main.c" "platform.c" "network.c" "tls.c"
                       INCLUDE_DIRS "."
                       REQUIRES trustmesh mbedtls esp_eth esp_wifi esp_netif esp_event nvs_flash app_update
                                bootloader_support efuse esp_partition esp_driver_tsens esp_timer spi_flash)

#pragma once
#include "esp_err.h"
#include "platform.h"

// Connect and wait for an IP address: Wi-Fi on real hardware, emulated Ethernet on QEMU.
esp_err_t tm_network_start(const tm_settings_t *s);

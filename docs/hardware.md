# Hardware

**You need no hardware for the demo.** This page is for running the device side on a real ESP32-C3.

> **Status:** the firmware runs in Espressif's QEMU. The board build compiles. Nobody has run it on a
> physical chip yet, so expect to debug the first start. Reports are welcome.

## Shopping list

| Part | Needed | Notes | Price (December 2026) |
|---|---|---|---:|
| ESP32-C3 board with 4 MB flash | 1; 2 to try a cloned or tampered device | Any of the three below | see below |
| USB data cable | 1 | Many charging cables have no data wires | – |
| Computer for the gateway | 1 | The same computer is fine. A Raspberry Pi 4 or 5 should work, but was not tested | – |
| Wi-Fi, 2.4 GHz | 1 | The ESP32-C3 has no 5 GHz | – |
| Spare board for eFuse tests | 1 | Only for AL2. **It cannot be reset** | as above |

| Board | About | Price seen |
|---|---|---:|
| ESP32-C3 SuperMini | Smallest and cheapest | $6 single, $14 for four |
| Seeed XIAO ESP32C3 | Battery charging, external antenna | $14 |
| Espressif ESP32-C3-DevKitM-1 | Official board, best documented | $10–15 |

Prices come from single shops ([SuperMini](https://protosupplies.com/product/esp32c3-supermini/),
[four-pack](https://budgetbuzz.deals/product/B0H8MVT8YJ/esp32-c3-supermini-development-board-4-pack-160mhz-risc-v-mcu-with-wifi-b0h8mvt8yj/),
[XIAO](https://qualityrcparts.com/esp32-supermini-guide/),
[DevKitM-1](https://www.adafruit.com/product/5337)) and vary a lot.

No sensor is needed: the firmware reports the chip's internal temperature.

**Chip revision.** AL2 needs revision v0.3 or later, because older chips have no Secure Boot v2
([Espressif](https://docs.espressif.com/projects/esp-idf/en/v5.5.5/esp32c3/security/secure-boot-v2.html)).
Check it before you buy more than one:

```bash
esptool.py --chip esp32c3 chip_id
```

**Why the ESP32-C3?** It is cheap, has an HMAC peripheral that uses a key software cannot read, supports
Secure Boot v2 and flash encryption, and Espressif offers an emulator for its security features. For a new
product, a chip with DICE in ROM or a separate secure element would be a stronger base.

## Measured in QEMU

| | |
|---|---:|
| Application image, board build with Wi-Fi | 884 KB |
| Application image, QEMU build | 544 KB |
| Application partition | 1.7 MB, two of them |
| Evidence | 464 bytes |

Times in an emulator say nothing about the chip, so none are given here.

## A: Development board (AL1), reversible

This burns no fuses. You can erase the board and use it for something else afterwards.

1. Start a gateway that accepts devices from the network ([Setup](setup.md), section 3), and find the PC's
   address in your network, for example `192.168.1.20`:

   ```bash
   trustmesh gateway --host 0.0.0.0
   ```

2. Build in an ESP-IDF v5.5.7 shell:

   ```bash
   cd firmware/esp32c3 && idf.py build
   ```

3. Register the image, then restart the gateway so that it loads the release:

   ```bash
   trustmesh release TM-ESP32-C3 1.0.0 1 --esp32 firmware/esp32c3/build/trustmesh-esp32c3.bin
   ```

4. Enroll and provision. The Wi-Fi password comes from the environment variable `TRUSTMESH_WIFI_PASSWORD`:

   ```bash
   TOKEN=$(trustmesh enroll desk-1 temperature-sensor)
   ```

   ```bash
   trustmesh esp32 --assurance software --bootloader firmware/esp32c3/build/bootloader/bootloader.bin --token "$TOKEN" --host 192.168.1.20 --wifi-ssid "My Wi-Fi" --out out/desk-1
   ```

5. Flash the firmware, then the settings:

   ```bash
   cd firmware/esp32c3 && idf.py -p PORT flash
   ```

   ```bash
   python -m esp_idf_nvs_partition_gen generate out/desk-1/nvs.csv out/desk-1/nvs.bin 0x6000
   ```

   ```bash
   esptool.py --chip esp32c3 -p PORT write_flash 0x11000 out/desk-1/nvs.bin
   ```

6. Watch it with `idf.py -p PORT monitor`. Expected state: **restricted**, because Secure Boot is off.

Delete `out/desk-1` afterwards. It contains the device secret and the Wi-Fi password.

**Try an attack:** change one text in `main.c`, build, flash with `idf.py app-flash` and do *not* run
`trustmesh release`. The device should be quarantined with `firmware.unknown`.

## B: Hardware-backed (AL2), irreversible

> **Stop and read.** Burned eFuses cannot be undone, by anyone. A mistake makes the board useless. After
> this, the board runs only firmware signed with your key. If you lose the key, you can never update it.
> **This procedure has not been tried on a real chip.** Use a spare board.

Practise in QEMU first ([Setup](setup.md), section 5). It runs the same bootloader code on fuses that are a
file.

The order matters: once `ENABLE_SECURITY_DOWNLOAD` is burned, no tool can read the fuses again. The bootloader
burns it on the first secure start. The factory therefore has to burn and check everything **before** that.

Follow Espressif's
[Security Features Enablement Workflows](https://docs.espressif.com/projects/esp-idf/en/v5.5.7/esp32c3/security/security-features-enablement-workflows.html)
for the exact commands of your ESP-IDF version. TrustMesh adds two keys and one check:

| Step | What | Where |
|---:|---|---|
| 1 | Generate and back up the Secure Boot signing key. Build with `sdkconfig.defaults;sdkconfig.secure` | PC |
| 2 | Burn a new 32-byte device secret with purpose `HMAC_UP` | BLOCK_KEY0 |
| 3 | Burn a new 32-byte key for the encrypted settings with purpose `HMAC_UP` | BLOCK_KEY1 |
| 4 | Burn flash encryption key and Secure Boot digest, enable both, close JTAG: Espressif's workflow | KEY2, KEY3, flags |
| 5 | Save the summary: `espefuse.py --chip esp32c3 -p PORT summary --format json --file efuse.json` | PC |
| 6 | `trustmesh esp32 --assurance hardware --uds uds.bin --efuse-summary efuse.json …` It refuses to certify if a fuse is missing | PC |
| 7 | Encrypt the settings with the key of step 3, write bootloader, application and settings | Flash |
| 8 | Burn `ENABLE_SECURITY_DOWNLOAD` last | Flag |
| 9 | Delete the device secret and both keys from the PC. Keep only the signing key, offline | PC |

The check in step 6 requires: `KEY_PURPOSE_0` = `HMAC_UP` with read protection, `SECURE_BOOT_EN`,
`SPI_BOOT_CRYPT_CNT` enabled, `DIS_PAD_JTAG`, `DIS_USB_JTAG`.

## Limits of the ESP32 firmware

- It reports temperature and answers attestation. It does not carry out commands.
- It does not install updates over the network yet. The gateway tells it about a new release and it answers
  `firmware.unsupported`. The simulator implements the complete update path.
- Provision again after the bootloader changes: its hash is part of the device identity.

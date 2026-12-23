# Setup

## 1. Install

You need Python 3.11 or newer. TrustMesh was tested with 3.11 to 3.14 on macOS.

```bash
python3 -m venv .venv
```

```bash
.venv/bin/pip install -e ".[dev]"
```

The commands below write `trustmesh` for `.venv/bin/trustmesh`. Activate the environment to use them as
they are:

```bash
source .venv/bin/activate
```

## 2. Lab: everything in one process

```bash
trustmesh lab
```

It prints a dashboard link. There is no login, because the lab contains only simulated devices and accepts
browsers on this computer only. Everything is temporary and is deleted when you press Ctrl+C.

| Option | Meaning |
|---|---|
| `--port`, `--dashboard-port` | Other ports than 8443 and 8080 |
| `--pace 2` | Slower scenarios, good for presentations |

In the terminal, with an exit code for scripts:

```bash
trustmesh demo tampered clone downgrade
```

## 3. Each role as its own process

This is closer to real use. Terminal 1:

```bash
trustmesh init
```

It creates all keys in `var/` and prints the operator token **once**. Then build and sign a release, and
start the gateway:

```bash
trustmesh release TM-ENV-1 1.0.0 1
```

```bash
trustmesh gateway
```

Terminal 2. Put the operator token into the environment, so that it does not end up in the shell history:

```bash
read -rs TRUSTMESH_OPERATOR_TOKEN && export TRUSTMESH_OPERATOR_TOKEN
```

```bash
TOKEN=$(trustmesh enroll lobby temperature-sensor)
```

```bash
trustmesh device lobby temperature-sensor --token "$TOKEN"
```

The device prints `lobby: trusted score=90`. Stop it with Ctrl+C and start it again without `--token`: it
keeps its identity.

Check the audit log after stopping the gateway:

```bash
trustmesh audit
```

| Model | Role |
|---|---|
| TM-ENV-1 | temperature-sensor |
| TM-AIR-1 | air-quality-sensor |
| TM-LOCK-1 | smart-lock |
| TM-GATE-1 | access-controller |
| TM-CAM-1 | camera |
| TM-ESP32-C3 | the ESP32 firmware |

**Policy.** Copy `src/trustmesh/policy.toml`, edit it and start the gateway with `--policy my-policy.toml`.

**Other machines.** `trustmesh gateway --host 0.0.0.0` accepts devices from the network. The dashboard stays
on localhost unless you set `--dashboard-host`; it then uses HTTPS with a certificate from the mesh CA.

**`var/` contains private keys.** Git ignores it. Never publish it.

## 4. Tests

```bash
pytest -n 6
```

It takes one to two minutes. Useful parts:

| Command | Runs |
|---|---|
| `pytest -m attack` | Only adversarial tests |
| `pytest tests/test_scenarios.py` | The 17 scenarios |
| `pytest tests/test_ablation.py` | Each defence removed in turn |
| `pytest --cov` | With coverage |
| `ruff check . && ruff format --check .` | Style and common security mistakes |
| `python tools/bench.py` | Measures and rewrites `docs/results.md` |

The C parser test needs clang or gcc. The firmware tests are skipped unless you do step 5.

## 5. ESP32-C3 firmware in QEMU

This runs the real firmware without a board. You need about 4 GB of disk space.

1. Install [ESP-IDF v5.5.7](https://docs.espressif.com/projects/esp-idf/en/v5.5.7/esp32c3/get-started/index.html)
   for `esp32c3`, and the emulator:

   ```bash
   python $IDF_PATH/tools/idf_tools.py install qemu-riscv32
   ```

2. In a shell where `export.sh` of ESP-IDF was sourced, build:

   ```bash
   cd firmware/esp32c3 && idf.py -B build-qemu -D SDKCONFIG=build-qemu/sdkconfig -D "SDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.qemu" build
   ```

3. Register the image as a reference value and start the gateway (steps as in section 3):

   ```bash
   trustmesh release TM-ESP32-C3 1.0.0 1 --esp32 firmware/esp32c3/build-qemu/trustmesh-esp32c3.bin
   ```

4. Enroll and provision. `10.0.2.2` is the PC as seen from inside QEMU:

   ```bash
   TOKEN=$(trustmesh enroll qemu-1 temperature-sensor)
   ```

   ```bash
   trustmesh esp32 --bootloader firmware/esp32c3/build-qemu/bootloader/bootloader.bin --token "$TOKEN" --host 10.0.2.2 --out out/qemu-1
   ```

5. Start the emulator with ESP-IDF's Python:

   ```bash
   python tools/esp32_qemu.py --build firmware/esp32c3/build-qemu --device out/qemu-1
   ```

The device shows up as **restricted** with score 76, because this build has no Secure Boot. That is correct.
The secure build reaches **trusted** with score 90. It needs a signing key and one more settings file:

```bash
cd firmware/esp32c3 && espsecure.py generate_signing_key --version 2 --scheme rsa3072 secure_boot_signing_key.pem
```

```bash
cd firmware/esp32c3 && idf.py -B build-secure -D SDKCONFIG=build-secure/sdkconfig -D "SDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.secure;sdkconfig.qemu" build
```

To run the firmware tests, tell them where the builds are:

```bash
TRUSTMESH_QEMU_BUILD=firmware/esp32c3/build-qemu TRUSTMESH_QEMU_SECURE_BUILD=firmware/esp32c3/build-secure pytest tests/test_esp32_qemu.py -n 4
```

## Problems

| Message | Reason |
|---|---|
| `Address already in use` | Another program uses the port. Choose others with `--port` and `--dashboard-port` |
| `enrollment.unregistered` | The device has no token, or it was enrolled at another deployment |
| `enrollment.bad_token` | The token was used, is older than 15 minutes, or is for another device |
| `firmware.unknown` | The image was rebuilt. Run `trustmesh release` for the new image and restart the gateway |
| `tls.rejected` in the log | Read the reason next to it. For an ESP32, provision again after changing the bootloader |
| Device names are refused | Use 2 to 31 lowercase letters, digits and hyphens |

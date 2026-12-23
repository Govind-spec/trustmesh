#!/usr/bin/env python3
"""Run the ESP32-C3 firmware in Espressif's QEMU, with emulated eFuses.

Use the Python environment of ESP-IDF (after ". $IDF_PATH/export.sh"), because this script needs
esptool, espefuse and the NVS partition generator::

    python tools/esp32_qemu.py --build firmware/esp32c3/build --device out/qemu-1

``--device`` is the folder that "trustmesh esp32" wrote. The first run burns the device secret and the
JTAG fuses into an emulated eFuse file next to it. A build with sdkconfig.secure also gets encrypted
settings, and its bootloader then burns the Secure Boot and flash encryption fuses itself.

Emulated fuses are a file on this PC: they show that the code paths work, not that a secret is protected.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import secrets
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

NVS_OFFSET, NVS_SIZE = 0x11000, 0x6000
QEMU = "qemu-system-riscv32"
EFUSE_BYTES, REVISION_0_3 = 1024, (38, 0x0C)  # chip revision v0.3, the first with Secure Boot v2


def qemu_command(efuse: Path) -> list[str]:
    return [
        *(QEMU, "-M", "esp32c3", "-nographic"),
        *("-drive", f"file={efuse},if=none,format=raw,id=efuse"),
        *("-global", "driver=nvram.esp32c3.efuse,property=drive,value=efuse"),
        *("-global", "driver=timer.esp32c3.timg,property=wdt_disable,value=true"),
    ]


def run(*args: object, **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run([str(a) for a in args], check=True, **kwargs)


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@contextlib.contextmanager
def download_mode(efuse: Path):
    """QEMU in the chip's download mode, reachable for espefuse. Yields the port argument."""
    port = free_port()
    strap = ("-global", "driver=esp32c3.gpio,property=strap_mode,value=0x02")
    serial = ("-serial", f"tcp:127.0.0.1:{port},server,nowait")
    process = subprocess.Popen([*qemu_command(efuse), *strap, *serial], stdin=subprocess.DEVNULL)
    try:
        time.sleep(1.5)
        yield f"socket://127.0.0.1:{port}"
    finally:
        process.terminate()
        process.wait(10)


def espefuse(port: str, *args: object, **kwargs) -> subprocess.CompletedProcess:
    return run(
        *(sys.executable, "-m", "espefuse", "--chip", "esp32c3", "--port", port, "--before", "no_reset"),
        *("--do-not-confirm", *args),
        **kwargs,
    )


def secure_build(build: Path) -> bool:
    return "CONFIG_SECURE_BOOT=y\n" in (build / "sdkconfig").read_text()


def burn_fuses(efuse: Path, device: Path, *, open_jtag: bool, secure: bool) -> None:
    blank = bytearray(EFUSE_BYTES)
    blank[REVISION_0_3[0]] = REVISION_0_3[1]
    efuse.write_bytes(blank)
    burn = ["BLOCK_KEY0", device / "uds.bin", "HMAC_UP"]
    if secure:
        (device / "nvs_key.bin").write_bytes(secrets.token_bytes(32))
        burn += ["BLOCK_KEY1", device / "nvs_key.bin", "HMAC_UP"]
    with download_mode(efuse) as port:
        espefuse(port, "burn_key", *burn, stdout=subprocess.DEVNULL)
    if not open_jtag:
        with download_mode(efuse) as port:
            espefuse(port, "burn_efuse", "DIS_PAD_JTAG", 1, "DIS_USB_JTAG", 1, stdout=subprocess.DEVNULL)


def build_flash(build: Path, device: Path, flash: Path) -> None:
    nvs, generator = device / "nvs.bin", (sys.executable, "-m", "esp_idf_nvs_partition_gen")
    if secure_build(build):
        protect = ("--keygen", "--key_protect_hmac", "--kp_hmac_inputkey", (device / "nvs_key.bin").resolve())
        run(
            *(*generator, "encrypt", (device / "nvs.csv").resolve(), nvs.name, hex(NVS_SIZE), *protect),
            *("--outdir", device.resolve()),
            cwd=device,
            stdout=subprocess.DEVNULL,
        )
        bootloader = ("0x0", "bootloader/bootloader.bin")  # ESP-IDF leaves it out of flash_args on purpose
    else:
        run(*generator, "generate", device / "nvs.csv", nvs, hex(NVS_SIZE), stdout=subprocess.DEVNULL)
        bootloader = ()
    run(
        *(sys.executable, "-m", "esptool", "--chip", "esp32c3", "merge_bin", "--output", flash.resolve()),
        *("--fill-flash-size", "4MB", "@flash_args", *bootloader),
        cwd=build,
        stdout=subprocess.DEVNULL,
    )
    with flash.open("r+b") as image:
        image.seek(NVS_OFFSET)
        image.write(nvs.read_bytes())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--build", type=Path, required=True, help="ESP-IDF build folder")
    parser.add_argument("--device", type=Path, required=True, help='folder written by "trustmesh esp32"')
    parser.add_argument("--open-jtag", action="store_true", help="leave the JTAG fuses alone")
    parser.add_argument("--update", action="store_true", help="replace the application, keep NVS and fuses")
    parser.add_argument("--summary", type=Path, help="write the eFuse summary as JSON and exit")
    args = parser.parse_args()
    if not shutil.which(QEMU):
        parser.error(f"{QEMU} is not on the PATH. Install it: idf_tools.py install qemu-riscv32")
    efuse, flash = args.device / "efuse.bin", args.device / "flash.bin"
    if not efuse.exists():
        print("Burning the emulated eFuses", flush=True)
        burn_fuses(efuse, args.device, open_jtag=args.open_jtag, secure=secure_build(args.build))
    if args.summary:
        with download_mode(efuse) as port:
            espefuse(port, "summary", "--format", "json", "--file", args.summary)
        return 0
    if not flash.exists():
        build_flash(args.build, args.device, flash)
    elif args.update:
        application = next(args.build.glob("trustmesh-*.bin")).read_bytes()
        with flash.open("r+b") as image:
            image.seek(0x20000)
            image.write(application.ljust(0x1A0000, b"\xff"))
    command = [
        *qemu_command(efuse),
        *("-drive", f"file={flash},if=mtd,format=raw", "-nic", "user,model=open_eth", "-serial", "mon:stdio"),
    ]
    os.execvp(command[0], command)


if __name__ == "__main__":
    raise SystemExit(main())

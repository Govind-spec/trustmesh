"""The ESP32-C3 firmware, run in QEMU against a real gateway, and attacked.

These tests need ESP-IDF and are skipped without it::

    . $IDF_PATH/export.sh
    TRUSTMESH_QEMU_BUILD=firmware/esp32c3/build pytest -m firmware -n 4

Set TRUSTMESH_QEMU_SECURE_BUILD as well to test the build with Secure Boot and flash encryption.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import shutil
import struct
from pathlib import Path

import pytest

from trustmesh import esp32, keys
from trustmesh.pki import Assurance
from trustmesh.policy import State

ROOT = Path(__file__).parent.parent
BUILD = os.environ.get("TRUSTMESH_QEMU_BUILD")
SECURE_BUILD = os.environ.get("TRUSTMESH_QEMU_SECURE_BUILD")
IDF_PYTHON = Path(os.environ.get("IDF_PYTHON_ENV_PATH", "missing")) / "bin" / "python"
APP = "trustmesh-esp32c3.bin"
FIRST_SECURE_BOOT = 240  # seconds. The board encrypts its whole flash first: 13 s on an M4
REFUSALS = (b"No bootable app partitions", b"Signature verification failed")

pytestmark = [
    pytest.mark.firmware,
    pytest.mark.skipif(
        not BUILD or not IDF_PYTHON.exists() or not shutil.which("qemu-system-riscv32"),
        reason="needs ESP-IDF, QEMU and TRUSTMESH_QEMU_BUILD",
    ),
]


class Board:
    """One emulated ESP32-C3: a folder with its flash and eFuse files."""

    def __init__(self, lab, folder: Path, build: Path, name: str = "qemu"):
        self.lab, self.folder, self.build, self.name = lab, folder, build, name
        manifest = esp32.sign_reference(lab.deployment, (build / APP).read_bytes(), esp32.MODEL, "1.0.0", 1)
        lab.platform.publish_release(manifest, None)
        esp32.provision(
            lab.deployment,
            out=folder,
            bootloader=(build / "bootloader" / "bootloader.bin").read_bytes(),
            token=lab.token(name, "temperature-sensor"),
            host="10.0.2.2",
            port=lab.gateway.port,
            assurance=Assurance.SIMULATED,
        )

    @contextlib.asynccontextmanager
    async def power(self, folder: Path | None = None, build: Path | None = None, *options: str):
        """Switch the board on. Yields its serial log, and prints it if the test fails meanwhile."""
        log = (folder or self.folder) / "serial.log"
        with log.open("wb") as output:
            process = await asyncio.create_subprocess_exec(
                *(IDF_PYTHON, ROOT / "tools" / "esp32_qemu.py", "--build", build or self.build),
                *("--device", folder or self.folder, *options),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=output,
                stderr=output,
            )
        try:
            yield log
        except BaseException:
            print(f"--- serial log of {log.parent.name} ---\n{log.read_text(errors='replace')[-12000:]}")
            raise
        finally:
            with contextlib.suppress(ProcessLookupError):
                process.terminate()
            await process.wait()

    @property
    def view(self) -> dict:
        return self.lab.platform.view(self.lab.device(self.name))

    async def attested(self, times: int = 1, seconds: float = 60) -> dict:
        """Wait until the gateway has judged this board ``times`` more times."""
        seen, last = 0, self._verdict_time()
        async with asyncio.timeout(seconds):
            while seen < times:
                await asyncio.sleep(0.1)
                if (now := self._verdict_time()) != last:
                    seen, last = seen + 1, now
        return self.view

    async def refused(self, log: Path, seconds: float = 60) -> None:
        """Wait until the bootloader says that it will not start the application."""
        async with asyncio.timeout(seconds):
            while True:
                await asyncio.sleep(0.1)
                if contains(log, *REFUSALS):
                    return

    def _verdict_time(self):
        device = self.lab.device(self.name)
        attestation = device and self.lab.platform.view(device)["attestation"]
        return attestation and attestation["issued_at"]


def contains(log: Path, *texts: bytes) -> bool:
    content = log.read_bytes()
    return any(text in content for text in texts)


def patched(image: bytes, old: bytes, new: bytes) -> bytes:
    """Change an ESP-IDF image and repair its checksum and hash, as an attacker would."""
    assert len(old) == len(new)
    assert image.count(old) >= 1
    size = esp32.parse(image).size
    data = bytearray(image[: size - 32].replace(old, new, 1))
    checksum, offset = 0xEF, 24
    for _ in range(data[1]):
        length = struct.unpack_from("<I", data, offset + 4)[0]
        for byte in data[offset + 8 : offset + 8 + length]:
            checksum ^= byte
        offset += 8 + length
    data[-1] = checksum
    return bytes(data) + keys.sha256(bytes(data))


async def test_board_attests_and_keeps_its_identity_over_a_reboot(lab, tmp_path):
    board = Board(lab, tmp_path / "board", Path(BUILD))
    async with board.power():
        first = await board.attested()
    # Everything is genuine, but this build has no Secure Boot, and the gateway notices.
    assert first["state"] == State.RESTRICTED
    assert first["assurance"] == Assurance.SIMULATED
    async with board.power():
        second = await board.attested()
    assert second["id"] == first["id"]
    assert second["state"] == State.RESTRICTED


async def test_patched_firmware_boots_but_is_quarantined(lab, tmp_path):
    board = Board(lab, tmp_path / "board", Path(BUILD))
    evil = tmp_path / "evil"
    shutil.copytree(BUILD, evil, ignore=lambda _, names: [n for n in names if n in ("esp-idf", "CMakeFiles")])
    (evil / APP).write_bytes(patched((evil / APP).read_bytes(), b"DICE identity in", b"evil identity in"))
    async with board.power(build=evil) as log:
        view = await board.attested()
    assert b"evil identity in" in log.read_bytes()  # the changed code really ran
    assert view["state"] == State.QUARANTINED
    assert "firmware.unknown" in str(view)


async def test_cloned_flash_and_fuses_are_detected(lab, tmp_path):
    board = Board(lab, tmp_path / "board", Path(BUILD))
    async with board.power():
        await board.attested()
        await asyncio.sleep(1)  # the acknowledgement must reach the gateway
    clone = tmp_path / "clone"
    shutil.copytree(board.folder, clone)
    async with board.power():  # the original moves on
        await board.attested()
        await asyncio.sleep(1)
    async with board.power(clone):
        view = await board.attested()
    assert view["state"] == State.QUARANTINED
    assert "identity.clone_suspected" in str(view) or "identity.state_rolled_back" in str(view)


@pytest.mark.skipif(not SECURE_BUILD, reason="needs TRUSTMESH_QEMU_SECURE_BUILD")
async def test_secure_boot_build_is_trusted_and_refuses_changed_flash(lab, tmp_path):
    board = Board(lab, tmp_path / "board", Path(SECURE_BUILD))
    async with board.power():
        view = await board.attested(seconds=FIRST_SECURE_BOOT)
        await asyncio.sleep(1)
    assert view["state"] == State.TRUSTED
    assert view["assurance"] == Assurance.SIMULATED  # emulated fuses are never more than AL0

    flash = board.folder / "flash.bin"
    application = (Path(SECURE_BUILD) / APP).read_bytes()
    assert application[4096:8192] not in flash.read_bytes()  # flash encryption is on
    with flash.open("r+b") as image:  # one changed block in the encrypted application
        image.seek(0x20000 + 0x8000)
        image.write(os.urandom(16))
    async with board.power() as log:
        await board.refused(log)
        with pytest.raises(TimeoutError):
            await board.attested(seconds=10)
        assert not contains(log, b"DICE identity")  # the changed application never started

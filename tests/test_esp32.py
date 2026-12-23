"""ESP32-C3 port: factory tools, and the C parser against the Python one. Needs no ESP-IDF."""

from __future__ import annotations

import csv
import json
import random
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from trustmesh import cbor, dice, esp32, keys, pki, release
from trustmesh.errors import DecodeError
from trustmesh.pki import Assurance
from trustmesh.provision import Deployment

ROOT = Path(__file__).parent.parent
COMPONENT = ROOT / "firmware" / "esp32c3" / "components" / "trustmesh"
FIXTURES = Path(__file__).parent / "fixtures"


def esp_image(*, version: str | None = "1.0.0", secure_version: int = 0, chip: int = 5) -> bytes:
    """A small image in the ESP-IDF format. test_esp32_qemu.py uses real ones."""
    segments = [bytes(256), b"code" * 50]
    if version is not None:
        descriptor = struct.pack("<II8x32s", 0xABCD5432, secure_version, version.encode())
        segments[0] = descriptor.ljust(256, b"\0")
    body = struct.pack("<BBBBI8xH7xB", 0xE9, len(segments), 2, 0x20, 0x40380000, chip, 1)[:24]
    body = body[:12] + struct.pack("<H", chip) + bytes(9) + b"\x01"
    checksum = 0xEF
    for data in segments:
        body += struct.pack("<II", 0x3C000020, len(data)) + data
        for byte in data:
            checksum ^= byte
    body = body.ljust((len(body) // 16 + 1) * 16 - 1, b"\0") + bytes([checksum])
    return body + keys.sha256(body)


# --- images -------------------------------------------------------------------------------------


def test_image_hash_and_version_are_read():
    image = esp_image(version="2.1.0", secure_version=4)
    parsed = esp32.parse(image + b"\xff" * 4096)  # a signature block may follow
    assert parsed == esp32.EspImage(image[-32:], len(image), "2.1.0", 4)
    assert esp32.parse(esp_image(version=None)).version is None


@pytest.mark.attack
@pytest.mark.parametrize("position", [0, 1, 12, 23, 40, 300, -1])
def test_changed_images_are_refused(position):
    image = bytearray(esp_image())
    image[position] ^= 0x41
    with pytest.raises(ValueError):
        esp32.parse(bytes(image))


def test_truncated_image_is_refused():
    for cut in (0, 10, 24, 200, len(esp_image()) - 1):
        with pytest.raises(ValueError):
            esp32.parse(esp_image()[:cut])


@pytest.fixture
def deployment(tmp_path):
    return Deployment.create(tmp_path / "net")


def test_reference_value_is_signed_for_the_right_version(deployment):
    image = esp_image(secure_version=2)
    manifest = esp32.sign_reference(deployment, image, esp32.MODEL, "1.0.0", 2)
    info = release.verify(manifest, keys.load_public(deployment.release_pub_file))
    assert (info.fwid, info.svn, info.model) == (image[-32:], 2, esp32.MODEL)
    for arguments in (("1.0.1", 2), ("1.0.0", 3)):
        with pytest.raises(ValueError):
            esp32.sign_reference(deployment, image, esp32.MODEL, *arguments)
    with pytest.raises(ValueError, match="bootloader"):
        esp32.sign_reference(deployment, esp_image(version=None), esp32.MODEL, "1.0.0", 2)


# --- provisioning -------------------------------------------------------------------------------


def provision(deployment, out, assurance, **options):
    return esp32.provision(
        deployment,
        out=out,
        bootloader=esp_image(version=None),
        token=bytes(24),
        host="10.0.2.2",
        port=8443,
        assurance=assurance,
        **options,
    )


def test_certificate_fits_the_key_that_the_chip_will_derive(deployment, tmp_path):
    certificate = provision(deployment, tmp_path / "out", Assurance.SOFTWARE, ssid='my "wifi", really')
    uds = (tmp_path / "out" / "uds.bin").read_bytes()
    device = dice.device_id_key(dice.cdi_layer0(uds, esp_image(version=None)[-32:]))
    assert pki.ueid_for(certificate.public_key()) == pki.ueid_for(device.public_key())
    with (tmp_path / "out" / "nvs.csv").open() as file:
        rows = {r["key"]: r["value"] for r in csv.DictReader(file)}
    assert rows["uds"] == uds.hex()
    assert rows["ssid"] == 'my "wifi", really'
    for name in ("uds.bin", "nvs.csv"):
        assert (tmp_path / "out" / name).stat().st_mode & 0o077 == 0


def test_secret_stays_out_of_flash_when_it_belongs_in_fuses(deployment, tmp_path):
    provision(deployment, tmp_path / "out", Assurance.SIMULATED)
    uds = (tmp_path / "out" / "uds.bin").read_bytes()
    assert uds.hex() not in (tmp_path / "out" / "nvs.csv").read_text()


@pytest.mark.attack
def test_hardware_assurance_needs_proof_that_the_fuses_are_burned(deployment, tmp_path):
    """The fixtures are real output of espefuse.py 4.14, before and after burning."""
    development = json.loads((FIXTURES / "espefuse_development.json").read_text())
    locked = json.loads((FIXTURES / "espefuse_locked.json").read_text())
    assert set(esp32.missing_fuses(development)) == {
        *("SECURE_BOOT_EN", "SPI_BOOT_CRYPT_CNT", "DIS_PAD_JTAG", "DIS_USB_JTAG"),
    }
    assert esp32.missing_fuses(locked) == []
    assert len(esp32.missing_fuses({})) == 6
    for options in ({}, {"efuse_summary": development, "uds": bytes(32)}, {"efuse_summary": locked}):
        with pytest.raises(ValueError, match="cannot endorse as hardware"):
            provision(deployment, tmp_path / "out", Assurance.HARDWARE, **options)
    provision(deployment, tmp_path / "out", Assurance.HARDWARE, efuse_summary=locked, uds=bytes(range(32)))


# --- the C parser -------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def harness(tmp_path_factory):
    compiler = shutil.which("clang") or shutil.which("cc")
    if not compiler:
        pytest.skip("needs a C compiler")
    program = tmp_path_factory.mktemp("c") / "harness"
    subprocess.run(
        [
            *(compiler, "-std=c11", "-g", "-O1", "-Wall", "-Wextra", "-Werror"),
            *("-fsanitize=address,undefined", "-fno-sanitize-recover=all"),
            *("-I", COMPONENT / "include", COMPONENT / "tm_cbor.c", COMPONENT / "test" / "cbor_harness.c"),
            *("-o", program),
        ],
        check=True,
    )
    return program


def test_c_encoder_writes_what_python_writes(harness):
    output = subprocess.run([harness, "encode"], capture_output=True, text=True, check=True).stdout.split()
    numbers = [0, 23, 24, 255, 256, 65535, 65536, 2**32 - 1, 2**32, -1, -24, -25, -70001]
    expected = [numbers, b"\xab" * 300, "text", {"no": False, "yes": True}, 21.5, [1]]
    assert output[0] == cbor.dumps(expected).hex()
    assert output[1] == "1"  # a full buffer is reported


def _candidates(count: int):
    """Valid messages, damaged messages and noise."""
    rng = random.Random(7)
    seeds = [
        cbor.dumps(m)
        for m in (
            {"id": 7, "ok": True},
            {"id": 2**40, "data": {"celsius": 21.5}},
            {"a": [1, [2, {"id": 3}]], "id": 5},
            {"nonce": bytes(32), "session": bytes(16)},
            [1, {"id": 1}],
        )
    ]
    yield from seeds
    yield b""
    yield b"\xbb\x80" + bytes(7)
    yield b"\x9b" + b"\xff" * 8
    yield b"\x81" * 200 + b"\x01"
    for i in range(count):
        data = bytearray(rng.choice(seeds))
        if i % 3 == 0:
            data = bytearray(rng.randbytes(rng.randrange(0, 40)))
        else:
            for _ in range(rng.randrange(1, 4)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            data = data[: rng.randrange(1, len(data) + 1)] if i % 2 else data
        yield bytes(data)


@pytest.mark.attack
def test_c_parser_is_memory_safe_and_accepts_everything_that_python_accepts(harness):
    inputs = list(_candidates(20_000))
    stream = b"".join(len(d).to_bytes(4, "big") + d for d in inputs)
    result = subprocess.run([harness, "decode"], input=stream, capture_output=True)
    assert result.returncode == 0, result.stderr.decode()[-2000:]  # a sanitizer report ends the program
    lines = result.stdout.decode().splitlines()
    assert len(lines) == len(inputs)
    accepted = 0
    for data, line in zip(inputs, lines, strict=True):
        complete, found, value = map(int, line.split())
        try:
            decoded = cbor.loads(data)
        except DecodeError:
            continue
        accepted += 1
        assert complete, data.hex()
        if isinstance(decoded, dict) and all(isinstance(k, str) for k in decoded):
            number = decoded.get("id")
            is_number = type(number) is int and number >= 0
            assert (found, value) == ((1, number) if is_number else (0, 0)), data.hex()
    assert accepted > 500

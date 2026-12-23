"""Factory and release tools for the ESP32-C3 port in ``firmware/esp32c3``.

The firmware's identity depends on two hashes that are fixed at build time: the bootloader hash (part
of CDI_0, so part of the device identity) and the application hash (the FWID). Both are the SHA-256
that ESP-IDF appends to every image, so they can be computed here without the chip.
"""

from __future__ import annotations

import csv
import json
import secrets
import struct
import time
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from . import dice, firmware, keys, release
from .pki import Assurance
from .provision import Deployment

MODEL = "TM-ESP32-C3"
_IMAGE_MAGIC, _DESCRIPTOR_MAGIC = 0xE9, 0xABCD5432
_CHIP_ESP32C3 = 5

# What must be burned before the factory may vouch for a hardware-protected secret. Names and values as
# in "espefuse.py summary --format json".
_REQUIRED_FUSES = {
    "KEY_PURPOSE_0": "HMAC_UP",
    "SECURE_BOOT_EN": True,
    "SPI_BOOT_CRYPT_CNT": "Enable",
    "DIS_PAD_JTAG": True,
    "DIS_USB_JTAG": True,
}


@dataclass(frozen=True)
class EspImage:
    digest: bytes  # SHA-256 over the image, as appended by esptool
    size: int
    version: str | None  # None: a bootloader, which has no application descriptor
    secure_version: int


def parse(data: bytes) -> EspImage:
    """Read an ESP-IDF image and check its appended hash. Signature blocks after the image are ignored."""
    if len(data) < 24 or data[0] != _IMAGE_MAGIC:
        raise ValueError("not an ESP-IDF image")
    if struct.unpack_from("<H", data, 12)[0] != _CHIP_ESP32C3:
        raise ValueError("this image is not for an ESP32-C3")
    if data[23] != 1:
        raise ValueError("this image has no SHA-256 at its end")
    offset = 24
    for _ in range(data[1]):
        if offset + 8 > len(data):
            raise ValueError("truncated ESP-IDF image")
        offset += 8 + struct.unpack_from("<I", data, offset + 4)[0]
    end = (offset // 16 + 1) * 16  # padding, then one checksum byte at the end of the 16-byte block
    digest = data[end : end + 32]
    if len(digest) != 32 or digest != keys.sha256(data[:end]):
        raise ValueError("the hash at the end of this image is wrong")
    version, secure_version = None, 0
    if struct.unpack_from("<I", data, 32)[0] == _DESCRIPTOR_MAGIC:
        secure_version = struct.unpack_from("<I", data, 36)[0]
        version = data[48:80].split(b"\0")[0].decode()
    return EspImage(digest, end + 32, version, secure_version)


def sign_reference(deployment: Deployment, data: bytes, model: str, version: str, svn: int) -> bytes:
    """Sign a release manifest for an ESP-IDF application. The gateway uses it as a reference value."""
    image = parse(data)
    if image.version is None:
        raise ValueError("this is a bootloader, not an application image")
    if image.version != version:
        raise ValueError(f"the image says it is version {image.version}, not {version}")
    if image.secure_version not in (0, svn):  # 0: built without hardware anti-rollback
        raise ValueError(f"the image has security version {image.secure_version}, not {svn}")
    reference = firmware.Image(
        raw=data[: image.size],
        version=version,
        security_counter=svn,
        device_class=firmware.device_class(model),
        payload=b"",
        digest=image.digest,
    )
    key = keys.load_private(deployment.release_key_file)
    return release.sign(key, reference, model, released_at=int(time.time()), notes="ESP-IDF application")


def missing_fuses(summary: dict) -> list[str]:
    """Names from an espefuse summary that do not have the value that AL2 needs."""

    def value(name: str):
        return summary.get(name, {}).get("value")

    missing = [name for name, wanted in _REQUIRED_FUSES.items() if value(name) != wanted]
    if not int(value("RD_DIS") or 0) & 1:  # bit 0: software cannot read BLOCK_KEY0
        missing.append("RD_DIS")
    return missing


def provision(
    deployment: Deployment,
    *,
    out: Path,
    bootloader: bytes,
    token: bytes,
    host: str,
    port: int,
    assurance: Assurance,
    uds: bytes | None = None,
    efuse_summary: dict | None = None,
    ssid: str = "",
    password: str = "",
) -> x509.Certificate:
    """Factory step for one chip. Writes the files that go onto it and returns the DeviceID certificate.

    ``uds.bin`` belongs in eFuse BLOCK_KEY0 with purpose HMAC_UP, ``nvs.csv`` in the NVS partition. For
    software assurance the secret is in NVS as well, because nothing is burned.
    """
    if assurance is Assurance.HARDWARE:
        missing = missing_fuses(efuse_summary or {})
        if missing:
            raise ValueError(f"cannot endorse as hardware: these fuses are not set: {', '.join(missing)}")
        if uds is None:
            raise ValueError("cannot endorse as hardware: pass the secret that was burned (--uds)")
    uds = uds or secrets.token_bytes(32)
    if len(uds) != 32:
        raise ValueError("the device secret must be 32 bytes")
    cdi0 = dice.cdi_layer0(uds, parse(bootloader).digest)
    certificate = deployment.endorse(dice.device_id_key(cdi0).public_key(), MODEL, assurance)
    mesh_ca = x509.load_pem_x509_certificate(deployment.mesh_cert_file.read_bytes())

    rows = [
        ("key", "type", "encoding", "value"),
        ("trustmesh", "namespace", "", ""),
        ("host", "data", "string", host),
        ("port", "data", "u16", port),
        ("device_cert", "data", "hex2bin", certificate.hex()),
        ("mesh_ca", "data", "hex2bin", mesh_ca.public_bytes(Encoding.DER).hex()),
        ("token", "data", "hex2bin", token.hex()),
    ]
    if ssid:
        rows += [("ssid", "data", "string", ssid), ("password", "data", "string", password)]
    if assurance is Assurance.SOFTWARE:
        rows.append(("uds", "data", "hex2bin", uds.hex()))
    out.mkdir(parents=True, exist_ok=True, mode=0o700)
    keys.write_secret(out / "nvs.csv", b"")
    with (out / "nvs.csv").open("w", newline="") as file:
        csv.writer(file).writerows(rows)
    keys.write_secret(out / "uds.bin", uds)
    return x509.load_der_x509_certificate(certificate)


def load_summary(path: Path) -> dict:
    return json.loads(path.read_text())

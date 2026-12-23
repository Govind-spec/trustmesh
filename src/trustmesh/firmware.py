"""Signed firmware images in the MCUboot container format.

Layout (little endian; field names from ``bootutil/image.h``)::

    image_header (32 B) | payload | protected TLVs | TLVs
                                    SEC_CNT           SHA256, KEYHASH, ECDSA_SIG
                                    UUID_CID

The hash and the signature cover the header, the payload *and* the protected TLVs. The security
counter and the device class therefore cannot be edited without breaking the signature.
``tests/test_firmware.py`` checks both directions against upstream ``imgtool``.
"""

from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

from .errors import SecurityError
from .keys import PrivateKey, PublicKey, fingerprint, sha256

IMAGE_MAGIC = 0x96F3B83D
TLV_INFO_MAGIC, TLV_PROT_INFO_MAGIC = 0x6907, 0x6908
TLV_KEYHASH, TLV_SHA256, TLV_ECDSA_SIG, TLV_SEC_CNT, TLV_UUID_CID = 0x01, 0x10, 0x22, 0x50, 0x75
HEADER = struct.Struct("<IIHHIIBBHII")
TLV = struct.Struct("<HH")
MAX_IMAGE = 4 << 20

_CLASS_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_DNS, "trustmesh.example")


@dataclass(frozen=True)
class Image:
    raw: bytes
    version: str
    security_counter: int
    device_class: bytes
    payload: bytes
    digest: bytes  # the FWID: SHA-256 over header, payload and protected TLVs


def device_class(model: str) -> bytes:
    return uuid.uuid5(_CLASS_NAMESPACE, model).bytes


def parse_version(text: str) -> tuple[int, int, int, int]:
    base, _, build = text.partition("+")
    try:
        major, minor, revision = (int(p) for p in base.split("."))
        result = (major, minor, revision, int(build or 0))
        HEADER.pack(0, 0, 0, 0, 0, 0, *result, 0)
    except (ValueError, struct.error) as exc:
        raise ValueError(f"bad version {text!r}: use MAJOR.MINOR.REVISION[+BUILD]") from exc
    return result


def _format_version(parts: tuple[int, int, int, int]) -> str:
    text = ".".join(str(p) for p in parts[:3])
    return f"{text}+{parts[3]}" if parts[3] else text


def build(payload: bytes, *, version: str, security_counter: int, model: str, key: PrivateKey) -> bytes:
    protected = TLV.pack(TLV_SEC_CNT, 4) + struct.pack("<I", security_counter)
    protected += TLV.pack(TLV_UUID_CID, 16) + device_class(model)
    protected = TLV.pack(TLV_PROT_INFO_MAGIC, len(protected) + TLV.size) + protected
    header = HEADER.pack(
        IMAGE_MAGIC, 0, HEADER.size, len(protected), len(payload), 0, *parse_version(version), 0
    )
    signed = header + payload + protected
    digest = sha256(signed)
    signature = key.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256())))
    tail = b"".join(
        TLV.pack(kind, len(value)) + value
        for kind, value in (
            (TLV_SHA256, digest),
            (TLV_KEYHASH, fingerprint(key.public_key())),
            (TLV_ECDSA_SIG, signature),
        )
    )
    return signed + TLV.pack(TLV_INFO_MAGIC, len(tail) + TLV.size) + tail


def _tlvs(raw: bytes, offset: int, magic: int) -> tuple[dict[int, bytes], int]:
    if len(raw) < offset + TLV.size:
        raise SecurityError("firmware.malformed", "missing TLV area")
    found, total = TLV.unpack_from(raw, offset)
    end = offset + total
    if found != magic or total < TLV.size or end > len(raw):
        raise SecurityError("firmware.malformed", "bad TLV header")
    entries: dict[int, bytes] = {}
    pos = offset + TLV.size
    while pos < end:
        if pos + TLV.size > end:
            raise SecurityError("firmware.malformed", "truncated TLV")
        kind, size = TLV.unpack_from(raw, pos)
        pos += TLV.size
        if pos + size > end or kind in entries:
            raise SecurityError("firmware.malformed", "TLV overrun or duplicate")
        entries[kind] = raw[pos : pos + size]
        pos += size
    return entries, end


def parse(raw: bytes) -> tuple[Image, dict[int, bytes]]:
    """Parse the structure only. The caller must not trust the result before :func:`verify`."""
    if not HEADER.size <= len(raw) <= MAX_IMAGE:
        raise SecurityError("firmware.malformed", "image size")
    magic, _, header_size, protected_size, size, _, *version, _ = HEADER.unpack_from(raw)
    if magic != IMAGE_MAGIC or header_size < HEADER.size:
        raise SecurityError("firmware.malformed", "not an MCUboot image")
    body_end = header_size + size
    protected, tail_start = _tlvs(raw, body_end, TLV_PROT_INFO_MAGIC)
    if tail_start - body_end != protected_size:
        raise SecurityError("firmware.malformed", "protected TLV size")
    tail, end = _tlvs(raw, tail_start, TLV_INFO_MAGIC)
    if end != len(raw):
        raise SecurityError("firmware.malformed", "trailing bytes")
    counter = protected.get(TLV_SEC_CNT, b"")
    if len(counter) != 4:
        raise SecurityError("firmware.no_security_counter", "image has no protected security counter")
    image = Image(
        raw=raw,
        version=_format_version(tuple(version)),
        security_counter=int.from_bytes(counter, "little"),
        device_class=protected.get(TLV_UUID_CID, b""),
        payload=raw[header_size:body_end],
        digest=sha256(raw[:tail_start]),
    )
    return image, tail


def verify(raw: bytes, key: PublicKey, *, model: str | None = None, min_counter: int = 0) -> Image:
    """Everything a boot loader checks before it runs an image, in order."""
    image, tail = parse(raw)
    if tail.get(TLV_SHA256) != image.digest:
        raise SecurityError("firmware.hash", "image hash does not match")
    if tail.get(TLV_KEYHASH) != fingerprint(key):
        raise SecurityError("firmware.unknown_signer", "image is signed by an unknown key")
    try:
        key.verify(tail.get(TLV_ECDSA_SIG, b""), image.digest, ec.ECDSA(Prehashed(hashes.SHA256())))
    except InvalidSignature as exc:
        raise SecurityError("firmware.signature", "image signature does not verify") from exc
    if model is not None and image.device_class != device_class(model):
        raise SecurityError("firmware.wrong_model", "image is for another device class")
    if image.security_counter < min_counter:
        raise SecurityError(
            "firmware.rollback", f"security counter {image.security_counter} is below {min_counter}"
        )
    return image


def measure(raw: bytes) -> bytes:
    """The boot ROM's measurement: hash what is in flash. Makes no judgement about it."""
    return parse(raw)[0].digest

"""DICE layering (TCG "DICE Attestation Architecture" v1.1).

DICE replaces "the device says its firmware is good" with "the device only owns the right key if its
firmware is good"::

    UDS  (per-chip secret, readable by the boot ROM only)
     |   HMAC(UDS, H(bootloader))
    CDI_0 --> DeviceID key    certified once by the manufacturer
     |   HMAC(CDI_0, H(TcbInfo))        TcbInfo holds the measured firmware hash, SVN and boot flags
    CDI_1 --> Alias key       certified by the DeviceID key at every boot

Changing one firmware byte changes the TcbInfo, therefore CDI_1, therefore the Alias key. The boot
layer erases UDS, CDI_0 and the DeviceID key before the application starts, so malicious firmware can
lie in its own messages but cannot obtain a certificate that names a different firmware hash.
"""

from __future__ import annotations

from dataclasses import dataclass

from .errors import DecodeError
from .keys import PrivateKey, derive_p256, hmac_sha256, sha256

OID_TCB_INFO = "2.23.133.5.4.1"
_OID_SHA256_DER = bytes.fromhex("0609608648016503040201")

# DICE OperationalFlags bit numbers
FLAG_NOT_SECURE = 1
FLAG_DEBUG = 3
_KNOWN_FLAGS = (FLAG_NOT_SECURE, FLAG_DEBUG)


@dataclass(frozen=True)
class TcbInfo:
    """The subset of DiceTcbInfo that TrustMesh emits. It is encoded in DER."""

    vendor: str
    model: str
    version: str
    svn: int
    fwid: bytes
    layer: int = 1
    flags: frozenset[int] = frozenset()

    def encode(self) -> bytes:
        fwid = _tlv(0x30, _OID_SHA256_DER + _tlv(0x04, self.fwid))
        body = (
            _tlv(0x80, self.vendor.encode())
            + _tlv(0x81, self.model.encode())
            + _tlv(0x82, self.version.encode())
            + _tlv(0x83, _uint(self.svn))
            + _tlv(0x84, _uint(self.layer))
            + _tlv(0xA6, fwid)
            + _tlv(0x87, _flags_encode(self.flags))
        )
        return _tlv(0x30, body)

    @classmethod
    def decode(cls, der: bytes) -> TcbInfo:
        tag, body, rest = _read(der)
        if tag != 0x30 or rest:
            raise DecodeError("TcbInfo is not one SEQUENCE")
        fields: list[bytes] = []
        for expected in (0x80, 0x81, 0x82, 0x83, 0x84, 0xA6, 0x87):
            tag, content, body = _read(body)
            if tag != expected:
                raise DecodeError("TcbInfo fields")
            fields.append(content)
        if body:
            raise DecodeError("TcbInfo has unknown fields")
        tag, fwid, rest = _read(fields[5])
        if tag != 0x30 or rest or not fwid.startswith(_OID_SHA256_DER):
            raise DecodeError("FWID must be one SHA-256 digest")
        tag, digest, rest = _read(fwid[len(_OID_SHA256_DER) :])
        if tag != 0x04 or rest or len(digest) != 32:
            raise DecodeError("FWID digest")
        try:
            vendor, model, version = (f.decode("utf-8") for f in fields[:3])
        except UnicodeDecodeError as exc:
            raise DecodeError("TcbInfo text") from exc
        info = cls(
            vendor=vendor,
            model=model,
            version=version,
            svn=int.from_bytes(fields[3], "big"),
            layer=int.from_bytes(fields[4], "big"),
            fwid=digest,
            flags=_flags_decode(fields[6]),
        )
        if info.encode() != der:  # rejects negative numbers, padding and non-minimal lengths
            raise DecodeError("TcbInfo is not DER")
        return info


def _tlv(tag: int, content: bytes) -> bytes:
    size = len(content)
    if size < 0x80:
        length = bytes([size])
    elif size < 0x100:
        length = bytes([0x81, size])
    else:
        length = bytes([0x82]) + size.to_bytes(2, "big")
    return bytes([tag]) + length + content


def _read(data: bytes) -> tuple[int, bytes, bytes]:
    if len(data) < 2:
        raise DecodeError("truncated DER")
    tag, size, start = data[0], data[1], 2
    if size & 0x80:
        width = size & 0x7F
        if width not in (1, 2) or len(data) < 2 + width:
            raise DecodeError("DER length")
        size, start = int.from_bytes(data[2 : 2 + width], "big"), 2 + width
    if len(data) < start + size:
        raise DecodeError("truncated DER")
    return tag, data[start : start + size], data[start + size :]


def _uint(value: int) -> bytes:
    return value.to_bytes(value.bit_length() // 8 + 1, "big")


def _flags_encode(flags: frozenset[int]) -> bytes:
    if not flags:
        return b"\x00"
    if not flags <= set(_KNOWN_FLAGS):
        raise ValueError("unknown operational flag")
    byte = sum(0x80 >> bit for bit in flags)
    return bytes([7 - max(flags), byte])


def _flags_decode(content: bytes) -> frozenset[int]:
    if content == b"\x00":
        return frozenset()
    if len(content) != 2:
        raise DecodeError("operational flags")
    return frozenset(bit for bit in range(8) if content[1] & (0x80 >> bit)) & frozenset(_KNOWN_FLAGS)


def cdi_layer0(uds: bytes, bootloader_digest: bytes) -> bytes:
    return hmac_sha256(uds, bootloader_digest)


def cdi_layer1(cdi0: bytes, tcb: TcbInfo) -> bytes:
    return hmac_sha256(cdi0, sha256(tcb.encode()))


def device_id_key(cdi0: bytes) -> PrivateKey:
    return derive_p256(cdi0, b"device-id")


def alias_key(cdi1: bytes) -> PrivateKey:
    return derive_p256(cdi1, b"alias")

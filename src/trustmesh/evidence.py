"""Attestation evidence: an Entity Attestation Token (RFC 9711) in COSE_Sign1.

Registered claims keep their IANA numbers. TrustMesh's own claims use the CWT private range (below
-65536).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import cbor, cose
from .errors import DecodeError, SecurityError
from .keys import PrivateKey, PublicKey, sha256

PROFILE = "tag:trustmesh.example,2026:evidence/v1"

NONCE, UEID, HWMODEL, UPTIME, DBGSTAT, EAT_PROFILE, BOOTCOUNT, BOOTSEED, SWNAME, SWVERSION = (
    10, 256, 259, 261, 263, 265, 267, 268, 270, 271,
)  # fmt: skip
TM_FIRMWARE, TM_BINDING, TM_CONTINUITY, TM_BOOT, TM_PLATFORM = -70001, -70002, -70003, -70004, -70005

DEBUG_ENABLED, DEBUG_DISABLED, DEBUG_DISABLED_SINCE_BOOT, DEBUG_PERMANENTLY_DISABLED = 0, 1, 2, 3

_TYPES = {
    NONCE: bytes,
    UEID: bytes,
    HWMODEL: bytes,
    UPTIME: int,
    DBGSTAT: int,
    EAT_PROFILE: str,
    BOOTCOUNT: int,
    BOOTSEED: bytes,
    SWNAME: str,
    SWVERSION: list,
    TM_FIRMWARE: bytes,
    TM_BINDING: bytes,
    TM_CONTINUITY: bytes,
    TM_BOOT: dict,
    TM_PLATFORM: str,
}


@dataclass(frozen=True)
class BootConfig:
    """What the boot layer reports about the platform's protections."""

    secure_boot: bool
    flash_encryption: bool
    rollback_counter: int

    def to_map(self) -> dict:
        return {"fe": self.flash_encryption, "rb": self.rollback_counter, "sb": self.secure_boot}


@dataclass(frozen=True)
class Evidence:
    nonce: bytes
    ueid: bytes
    model: str
    uptime: int
    debug: int
    boot_count: int
    boot_seed: bytes
    software: str
    version: str
    firmware: bytes  # what the firmware *says* it is; the verifier compares it with the certified FWID
    binding: bytes
    continuity: bytes
    boot: BootConfig
    platform: str = "simulator"
    profile: str = field(default=PROFILE)

    def claims(self) -> dict:
        return {
            NONCE: self.nonce,
            UEID: self.ueid,
            HWMODEL: self.model.encode(),
            UPTIME: self.uptime,
            DBGSTAT: self.debug,
            EAT_PROFILE: self.profile,
            BOOTCOUNT: self.boot_count,
            BOOTSEED: self.boot_seed,
            SWNAME: self.software,
            SWVERSION: [self.version],
            TM_FIRMWARE: self.firmware,
            TM_BINDING: self.binding,
            TM_CONTINUITY: self.continuity,
            TM_BOOT: self.boot.to_map(),
            TM_PLATFORM: self.platform,
        }

    def sign(self, alias_key: PrivateKey) -> bytes:
        return cose.sign1(alias_key, cbor.dumps(self.claims()), cose.TYPE_EVIDENCE)


def verify(message: bytes, alias_key: PublicKey) -> Evidence:
    claims = cbor.loads_map(cose.verify1(message, alias_key, cose.TYPE_EVIDENCE))
    if set(claims) != set(_TYPES) or any(type(claims[k]) is not t for k, t in _TYPES.items()):
        raise DecodeError("evidence claims")
    if claims[EAT_PROFILE] != PROFILE:
        raise SecurityError("evidence.profile", "unknown evidence profile")
    boot, version = claims[TM_BOOT], claims[SWVERSION]
    if (
        {k: type(v) for k, v in boot.items()} != {"fe": bool, "rb": int, "sb": bool}
        or len(version) != 1
        or type(version[0]) is not str
    ):
        raise DecodeError("evidence claims")
    return Evidence(
        nonce=claims[NONCE],
        ueid=claims[UEID],
        model=claims[HWMODEL].decode("utf-8", "replace"),
        uptime=claims[UPTIME],
        debug=claims[DBGSTAT],
        boot_count=claims[BOOTCOUNT],
        boot_seed=claims[BOOTSEED],
        software=claims[SWNAME],
        version=version[0],
        firmware=claims[TM_FIRMWARE],
        binding=claims[TM_BINDING],
        continuity=claims[TM_CONTINUITY],
        boot=BootConfig(boot["sb"], boot["fe"], boot["rb"]),
        platform=claims[TM_PLATFORM],
    )


def channel_binding(gateway_cert: bytes, alias_fingerprint: bytes, session: bytes) -> bytes:
    """Tie evidence to one TLS session, so that it cannot be relayed into another one.

    The device computes this from the certificate *it* saw. A machine in the middle with any other
    certificate, even a valid one, gets evidence that the real gateway rejects.
    """
    return sha256(b"TrustMesh-binding-v1", sha256(gateway_cert), alias_fingerprint, session)


def continuity_genesis(token: bytes) -> bytes:
    """First link of the continuity chain. Both sides know the one-time enrollment token."""
    return sha256(b"TrustMesh-continuity-v1-genesis", token)


def continuity_next(head: bytes, nonce: bytes, evidence: bytes) -> bytes:
    """Advance the chain. Two copies of one identity cannot both follow it: see docs/protocol.md."""
    return sha256(b"TrustMesh-continuity-v1", head, nonce, sha256(evidence))

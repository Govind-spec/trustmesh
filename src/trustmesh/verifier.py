"""The verifier: turns evidence into an attestation result.

:func:`appraise` is a pure function. Everything it needs arrives as an argument and it changes no
state, so each rule can be tested on its own and the same inputs always give the same verdict.
"""

from __future__ import annotations

import hmac
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

from . import evidence as ev
from .dice import FLAG_DEBUG, FLAG_NOT_SECURE
from .ear import AttestationResult, Claim, Tier, tier_of
from .errors import SecurityError
from .keys import fingerprint
from .pki import Assurance, DeviceIdentity
from .release import Release

POLICY_ID = "tag:trustmesh.example,2026:policy/appraisal-v1"
CRYPTO_FAILED = 99  # AR4SI: "Cryptographic validation of the Evidence has failed"


class ReleaseStatus(StrEnum):
    ACTIVE = "active"
    WITHDRAWN = "withdrawn"  # known vulnerable: must be replaced


@dataclass(frozen=True)
class Reason:
    code: str
    message: str
    tier: Tier


@dataclass(frozen=True)
class Challenge:
    nonce: bytes
    session: bytes
    gateway_cert: bytes
    issued_at: float
    lifetime: float


@dataclass(frozen=True)
class Known:
    """What the registry remembers about this device."""

    ueid: str
    continuity: tuple[bytes, ...]  # acceptable chain heads, newest first
    boot_count: int


@dataclass(frozen=True)
class Catalogue:
    """Reference values for one device model."""

    releases: Mapping[bytes, tuple[Release, ReleaseStatus]]
    minimum_svn: int

    @property
    def latest(self) -> Release | None:
        active = [r for r, status in self.releases.values() if status is ReleaseStatus.ACTIVE]
        return max(active, key=lambda r: (r.svn, r.released_at), default=None)


@dataclass(frozen=True)
class Appraisal:
    result: AttestationResult
    reasons: tuple[Reason, ...]
    evidence: ev.Evidence | None
    continuity_used: bytes | None  # the chain head that matched, if any
    is_latest: bool


def appraise(
    message: bytes,
    *,
    identity: DeviceIdentity,
    challenge: Challenge,
    known: Known,
    catalogue: Catalogue,
    now: float,
    result_lifetime: int,
) -> Appraisal:
    vector: dict[Claim, int] = {}
    reasons: list[Reason] = []

    def record(claim: Claim, value: int, code: str = "", text: str = "") -> None:
        vector[claim] = max(vector.get(claim, 0), value)
        if code:
            reasons.append(Reason(code, text, tier_of(value)))

    evidence: ev.Evidence | None = None
    continuity_used: bytes | None = None
    try:
        evidence = ev.verify(message, identity.alias_key)
    except SecurityError as exc:
        for claim in (Claim.INSTANCE_IDENTITY, Claim.CONFIGURATION, Claim.EXECUTABLES):
            record(claim, CRYPTO_FAILED)
        reasons.append(Reason(exc.code, str(exc), Tier.CONTRAINDICATED))

    if evidence is not None:
        fresh = _check_freshness(evidence, identity, challenge, now, record)
        if fresh:
            continuity_used = _check_instance(evidence, known, record)
        _check_configuration(evidence, identity, record)
    _check_executables(evidence, identity, catalogue, record)

    # Only the manufacturer's endorsement can support a statement about hardware. For AL0 and AL1 the
    # claim is left out: AR4SI has no value for "simulated", and "no assertion" is the honest answer.
    if identity.assurance is Assurance.HARDWARE:
        record(Claim.HARDWARE, 2)
        if evidence is not None and evidence.boot.flash_encryption:
            record(Claim.STORAGE_OPAQUE, 2)

    reasons.sort(key=lambda r: -r.tier)
    latest = catalogue.latest
    result = AttestationResult(
        ueid=identity.id,
        nonce=challenge.nonce,
        vector=vector,
        issued_at=int(now),
        expires_at=int(now) + result_lifetime,
        policy_id=POLICY_ID,
        assurance=int(identity.assurance),
        fwid=identity.tcb.fwid,
        version=identity.tcb.version,
        reasons=tuple(r.code for r in reasons),
    )
    return Appraisal(
        result=result,
        reasons=tuple(reasons),
        evidence=evidence,
        continuity_used=continuity_used,
        is_latest=latest is not None and latest.fwid == identity.tcb.fwid,
    )


def _check_freshness(evidence, identity, challenge, now, record) -> bool:
    """Replay and relay protection."""
    ok = True
    if not hmac.compare_digest(evidence.nonce, challenge.nonce):
        record(
            Claim.INSTANCE_IDENTITY, 96, "evidence.replayed", "Nonce does not answer the current challenge"
        )
        ok = False
    elif now - challenge.issued_at > challenge.lifetime:
        record(Claim.INSTANCE_IDENTITY, 96, "evidence.late", "The answer came after the challenge expired")
        ok = False
    expected = ev.channel_binding(challenge.gateway_cert, fingerprint(identity.alias_key), challenge.session)
    if not hmac.compare_digest(evidence.binding, expected):
        record(Claim.INSTANCE_IDENTITY, 96, "evidence.relayed", "Evidence is bound to another TLS session")
        ok = False
    return ok


def _check_instance(evidence, known, record) -> bytes | None:
    """Is this the one device that we enrolled, or a second copy of its keys?"""
    if evidence.ueid.hex() != known.ueid:
        record(Claim.INSTANCE_IDENTITY, 96, "identity.ueid_mismatch", "Evidence names another device")
        return None
    used = next((h for h in known.continuity if hmac.compare_digest(h, evidence.continuity)), None)
    if used is None:
        record(
            Claim.INSTANCE_IDENTITY,
            96,
            "identity.clone_suspected",
            "Attestation history has forked: two devices are using one identity",
        )
        return None
    if evidence.boot_count < known.boot_count:
        record(Claim.INSTANCE_IDENTITY, 96, "identity.state_rolled_back", "Boot counter went backwards")
        return None
    record(Claim.INSTANCE_IDENTITY, 2)
    return used


def _check_configuration(evidence, identity, record) -> None:
    """Certified DICE flags outrank what the firmware says about itself."""
    debug = FLAG_DEBUG in identity.tcb.flags or evidence.debug == ev.DEBUG_ENABLED
    insecure = FLAG_NOT_SECURE in identity.tcb.flags or not evidence.boot.secure_boot
    if debug:
        record(Claim.CONFIGURATION, 96, "config.debug_enabled", "The debug port is open")
    if insecure:
        record(Claim.CONFIGURATION, 32, "config.secure_boot_off", "Secure boot is not enforced")
    if not debug and not insecure:
        record(Claim.CONFIGURATION, 2)


def _check_executables(evidence, identity, catalogue, record) -> None:
    """Judge the hash that the boot layer certified. The firmware's own claim is only compared to it."""
    tcb = identity.tcb
    if evidence is not None and not hmac.compare_digest(evidence.firmware, tcb.fwid):
        record(
            Claim.EXECUTABLES,
            96,
            "firmware.measurement_forged",
            "Firmware reports a different hash from the one its boot layer certified",
        )
    entry = catalogue.releases.get(tcb.fwid)
    if entry is None:
        record(
            Claim.EXECUTABLES, 96, "firmware.unknown", "Measured firmware does not match any signed release"
        )
        return
    release, status = entry
    if (release.svn, release.version) != (tcb.svn, tcb.version):
        record(Claim.EXECUTABLES, 96, "firmware.svn_mismatch", "Certified version differs from the release")
    if release.svn < catalogue.minimum_svn:
        record(
            Claim.EXECUTABLES,
            96,
            "firmware.rollback",
            f"Security version {release.svn} is below the required minimum {catalogue.minimum_svn}",
        )
    elif status is ReleaseStatus.WITHDRAWN:
        record(Claim.EXECUTABLES, 32, "firmware.withdrawn", "This release has a known vulnerability")
    record(Claim.EXECUTABLES, 3)  # 3: approved executables were loaded during boot

"""Attestation results: EAR (draft-ietf-rats-ear-04) as a CWT, with an AR4SI trust vector (draft -11).

The verifier signs its verdict and the gateway checks that signature before it grants anything. The
two run in one process here, but the boundary is real: moving the verifier to another machine (for
example a Veraison deployment) needs no change to the gateway's enforcement logic.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum

from . import __version__, cbor, cose
from .errors import DecodeError, SecurityError
from .keys import PrivateKey, PublicKey

PROFILE = "tag:ietf.org,2026:rats/ear#04"
SUBMOD = "trustmesh-device"
CLAIM_EXP, CLAIM_IAT, CLAIM_NONCE, CLAIM_PROFILE, CLAIM_SUBMODS = 4, 6, 10, 265, 266
STATUS, VECTOR, POLICY_IDS, VERIFIER_ID, ATTESTER_CLAIMS, VERIFIER_CLAIMS = 1000, 1001, 1003, 1004, 1005, 1006


class Claim(IntEnum):
    """AR4SI trustworthiness claims (CBOR labels). A claim we cannot judge is left out."""

    INSTANCE_IDENTITY = 0
    CONFIGURATION = 1
    EXECUTABLES = 2
    HARDWARE = 4
    STORAGE_OPAQUE = 6

    @property
    def label(self) -> str:
        return self.name.lower().replace("_", "-")


class Tier(IntEnum):
    NONE = 0
    AFFIRMING = 2
    WARNING = 32
    CONTRAINDICATED = 96

    @property
    def label(self) -> str:
        return self.name.lower()


def tier_of(value: int) -> Tier:
    if value >= 96:
        return Tier.CONTRAINDICATED
    if value >= 32:
        return Tier.WARNING
    if value >= 2:
        return Tier.AFFIRMING
    return Tier.NONE


@dataclass(frozen=True)
class AttestationResult:
    ueid: str
    nonce: bytes
    vector: dict[Claim, int]
    issued_at: int
    expires_at: int
    policy_id: str
    assurance: int
    fwid: bytes
    version: str
    reasons: tuple[str, ...]

    @property
    def status(self) -> Tier:
        """The worst claim decides. Good claims never compensate for a bad one."""
        return max((tier_of(v) for v in self.vector.values()), default=Tier.NONE)

    def sign(self, key: PrivateKey) -> bytes:
        appraisal = {
            STATUS: int(self.status),
            VECTOR: {int(k): v for k, v in self.vector.items()},
            POLICY_IDS: [self.policy_id],
            CLAIM_NONCE: self.nonce,
            ATTESTER_CLAIMS: {"fwid": self.fwid, "swversion": self.version, "ueid": bytes.fromhex(self.ueid)},
            VERIFIER_CLAIMS: {"assurance": self.assurance, "reasons": list(self.reasons)},
        }
        claims = {
            CLAIM_PROFILE: PROFILE,
            STATUS: int(self.status),
            CLAIM_IAT: self.issued_at,
            CLAIM_EXP: self.expires_at,
            VERIFIER_ID: {0: "https://trustmesh.example", 1: f"trustmesh-verifier {__version__}"},
            CLAIM_SUBMODS: {SUBMOD: appraisal},
        }
        return cose.sign1(key, cbor.dumps(claims), cose.TYPE_RESULT)


def verify(token: bytes, key: PublicKey, *, now: float, nonce: bytes, ueid: str) -> AttestationResult:
    """The relying party's side: check signature, freshness and subject before using the verdict."""
    claims = cbor.loads_map(cose.verify1(token, key, cose.TYPE_RESULT))
    try:
        appraisal = claims[CLAIM_SUBMODS][SUBMOD]
        result = AttestationResult(
            ueid=appraisal[ATTESTER_CLAIMS]["ueid"].hex(),
            nonce=appraisal[CLAIM_NONCE],
            vector={Claim(k): v for k, v in appraisal[VECTOR].items()},
            issued_at=claims[CLAIM_IAT],
            expires_at=claims[CLAIM_EXP],
            policy_id=appraisal[POLICY_IDS][0],
            assurance=appraisal[VERIFIER_CLAIMS]["assurance"],
            fwid=appraisal[ATTESTER_CLAIMS]["fwid"],
            version=appraisal[ATTESTER_CLAIMS]["swversion"],
            reasons=tuple(appraisal[VERIFIER_CLAIMS]["reasons"]),
        )
        profile, status = claims[CLAIM_PROFILE], appraisal[STATUS]
    except (KeyError, TypeError, ValueError, AttributeError, IndexError) as exc:
        raise DecodeError(f"attestation result: {exc!r}") from exc
    if profile != PROFILE or status != result.status:
        raise SecurityError("result.inconsistent", "status does not follow from the trust vector")
    if result.nonce != nonce or result.ueid != ueid:
        raise SecurityError("result.subject", "result is for another device or challenge")
    if now >= result.expires_at:
        raise SecurityError("result.expired", "attestation result has expired")
    return result

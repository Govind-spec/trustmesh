"""Trust score: one explainable number from 0 to 100.

    score = posture x reputation x freshness        (capped when any claim is contraindicated)

* **posture** (0-100) comes from the attestation result: what the device *is*.
* **reputation** (0-1) comes from recent incidents: what the device *does*. It recovers with time.
* **freshness** (0-1) decays after the attestation result expires: what we *still know*.

The factors are multiplied because an additive score lets strengths hide weaknesses: a device with
perfect identity and behaviour but unknown firmware must not average out to "mostly trusted".
"""

from __future__ import annotations

from dataclasses import dataclass

from .ear import AttestationResult, Claim, Tier, tier_of

POINTS = {"identity": 25, "firmware": 35, "configuration": 20, "currency": 10, "hardware": 10}
CONTRAINDICATED_CAP = 20

# How much one incident takes from reputation.
INCIDENTS = {
    "policy.denied": 0.15,
    "telemetry.implausible": 0.10,
    "telemetry.rate_limited": 0.10,
    "firmware.update_rejected": 0.05,
    "protocol.violation": 0.30,
    "attestation.timeout": 0.25,
}

_TIER_FRACTION = {Tier.AFFIRMING: 1.0, Tier.WARNING: 0.3, Tier.CONTRAINDICATED: 0.0, Tier.NONE: 0.0}
_HARDWARE_POINTS = {0: 0, 1: 4, 2: 10}


@dataclass(frozen=True)
class Reputation:
    value: float = 1.0
    updated_at: float = 0.0

    def at(self, now: float, half_life: float) -> float:
        elapsed = max(0.0, now - self.updated_at)
        return 1.0 - (1.0 - self.value) * 0.5 ** (elapsed / half_life)

    def after(self, incident: str, now: float, half_life: float) -> Reputation:
        return Reputation(max(0.0, self.at(now, half_life) - INCIDENTS[incident]), now)


@dataclass(frozen=True)
class Score:
    total: int
    posture: int
    reputation: float
    freshness: float
    parts: dict[str, int]
    capped: bool

    def to_dict(self) -> dict:
        return {
            "total": self.total,
            "posture": self.posture,
            "reputation": round(self.reputation, 3),
            "freshness": round(self.freshness, 3),
            "parts": self.parts,
            "max": POINTS,
            "capped": self.capped,
        }


ZERO = Score(0, 0, 0.0, 0.0, dict.fromkeys(POINTS, 0), False)


def score(
    result: AttestationResult | None,
    *,
    is_latest: bool,
    reputation: Reputation,
    now: float,
    half_life: float,
) -> Score:
    if result is None:
        return ZERO

    def fraction(claim: Claim) -> float:
        return _TIER_FRACTION[tier_of(result.vector.get(claim, 0))]

    executables = fraction(Claim.EXECUTABLES)
    parts = {
        "identity": round(POINTS["identity"] * fraction(Claim.INSTANCE_IDENTITY)),
        "firmware": round(POINTS["firmware"] * executables),
        "configuration": round(POINTS["configuration"] * fraction(Claim.CONFIGURATION)),
        "currency": (10 if is_latest else 5) if executables == 1.0 else 0,
        "hardware": _HARDWARE_POINTS[result.assurance],
    }
    posture = sum(parts.values())
    lifetime = max(1, result.expires_at - result.issued_at)
    overdue = max(0.0, now - result.expires_at)
    freshness = max(0.0, 1.0 - overdue / lifetime)
    behaviour = reputation.at(now, half_life)
    total = round(posture * behaviour * freshness)
    capped = result.status is Tier.CONTRAINDICATED
    if capped:
        total = min(total, CONTRAINDICATED_CAP)
    return Score(total, posture, behaviour, freshness, parts, capped)

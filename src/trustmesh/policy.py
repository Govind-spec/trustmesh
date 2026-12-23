"""Policy decision point: who may do what, right now.

Default deny. A decision needs the device's *current* state and score, so there is no long-lived token
that keeps working after trust is lost.
"""

from __future__ import annotations

import math
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from importlib import resources
from pathlib import Path

from .ear import Tier
from .pki import Assurance
from .trust import Score
from .verifier import Appraisal


class State(StrEnum):
    PENDING = "pending"  # enrolled, not attested yet
    TRUSTED = "trusted"
    RESTRICTED = "restricted"  # may report, may not command
    QUARANTINED = "quarantined"  # may only attest and download firmware
    REVOKED = "revoked"  # permanent


@dataclass(frozen=True)
class Role:
    publish: frozenset[str]
    request: frozenset[str]
    accept: frozenset[str]


@dataclass(frozen=True)
class ActionRule:
    min_score: int
    min_assurance: Assurance


@dataclass(frozen=True)
class Decision:
    allow: bool
    code: str
    message: str


ALLOW = Decision(True, "policy.allowed", "Allowed by role")


@dataclass(frozen=True)
class Policy:
    challenge_lifetime: float
    result_lifetime: int
    reattest_at: float
    trusted_at: int
    restricted_at: int
    recovery_margin: int
    reputation_half_life: float
    enrollment_token_lifetime: float
    telemetry_per_second: float
    telemetry_burst: int
    handshake_timeout: float
    pending_connections: int
    roles: Mapping[str, Role]
    actions: Mapping[str, ActionRule]
    topics: Mapping[str, Mapping[str, tuple[float, float]]]

    @classmethod
    def load(cls, path: Path | None = None, **overrides) -> Policy:
        text = (
            path.read_text("utf-8")
            if path
            else resources.files("trustmesh").joinpath("policy.toml").read_text("utf-8")
        )
        raw = tomllib.loads(text)
        fields = {**raw["attestation"], **raw["trust"], **raw["limits"], **overrides}
        policy = cls(
            **fields,
            roles={
                name: Role(*(frozenset(r[k]) for k in ("publish", "request", "accept")))
                for name, r in raw["roles"].items()
            },
            actions={
                name: ActionRule(a["min_score"], Assurance(a["min_assurance"]))
                for name, a in raw["actions"].items()
            },
            topics={
                name: {f: (float(lo), float(hi)) for f, (lo, hi) in t.items()}
                for name, t in raw["topics"].items()
            },
        )
        policy._validate()
        return policy

    def _validate(self) -> None:
        """Refuse to start with a policy that has a typo in it, rather than silently deny or allow."""
        for name, role in self.roles.items():
            if unknown := role.publish - set(self.topics):
                raise ValueError(f"role {name}: undefined topics {sorted(unknown)}")
            if unknown := (role.request | role.accept) - set(self.actions):
                raise ValueError(f"role {name}: undefined actions {sorted(unknown)}")
        if not 0 < self.restricted_at < self.trusted_at <= 100 or not 0 < self.reattest_at < 1:
            raise ValueError("trust thresholds or reattest_at are out of range")

    # --- decisions ---------------------------------------------------------------------------

    def may_publish(self, role: str, state: State, topic: str) -> Decision:
        if state not in (State.TRUSTED, State.RESTRICTED):
            return Decision(False, "policy.state", f"A {state} device may not publish")
        if role not in self.roles or topic not in self.roles[role].publish:
            return Decision(False, "policy.denied", f"Role {role} may not publish {topic}")
        return ALLOW

    def may_request(self, role: str, state: State, score: int, assurance: Assurance, action: str) -> Decision:
        if role not in self.roles or action not in self.roles[role].request:
            return Decision(False, "policy.denied", f"Role {role} may not request {action}")
        if state is not State.TRUSTED:
            return Decision(False, "policy.state", f"A {state} device may not command others")
        rule = self.actions[action]
        if score < rule.min_score:
            return Decision(
                False, "policy.score", f"{action} needs score {rule.min_score}, device has {score}"
            )
        if assurance < rule.min_assurance:
            return Decision(False, "policy.assurance", f"{action} needs {rule.min_assurance.label}")
        return ALLOW

    def may_receive(self, role: str, state: State, action: str) -> Decision:
        """The target is checked too: a command must not go to a device that cannot be trusted."""
        if role not in self.roles or action not in self.roles[role].accept:
            return Decision(False, "policy.target", f"Role {role} does not accept {action}")
        if state is not State.TRUSTED:
            return Decision(False, "policy.target", f"Target is {state}")
        return ALLOW

    def implausible(self, topic: str, data: object) -> str | None:
        """Describe the problem if ``data`` cannot be a real reading for ``topic``."""
        fields = self.topics[topic]
        if not isinstance(data, dict) or set(data) != set(fields):
            return f"expected fields {sorted(fields)}"
        for name, (low, high) in fields.items():
            value = data[name]
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
                return f"{name} is not a number"
            if not low <= value <= high:
                return f"{name}={value:g} is outside {low:g}..{high:g}"
        return None

    # --- state machine -----------------------------------------------------------------------

    def next_state(self, current: State, held: bool, score: Score, status: Tier) -> State:
        """Map a score to a state. Falling is immediate; climbing needs ``recovery_margin`` more."""
        if current is State.REVOKED:
            return State.REVOKED
        if held or status is Tier.CONTRAINDICATED or score.total < self.restricted_at:
            return State.QUARANTINED
        margin = 0 if current in (State.TRUSTED, State.PENDING) else self.recovery_margin
        if status is Tier.AFFIRMING and score.total >= self.trusted_at + margin:
            return State.TRUSTED
        return State.RESTRICTED


# Findings that a firmware update can fix. Every other contraindicated finding needs a human decision.
SELF_HEALING = frozenset({"firmware.rollback"})


def hold_reason(appraisal: Appraisal) -> str | None:
    """Return the finding that must keep the device in quarantine until an operator decides."""
    for reason in appraisal.reasons:
        if reason.tier is Tier.CONTRAINDICATED and reason.code not in SELF_HEALING:
            return reason.code
    return None

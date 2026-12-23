"""Do the scenarios really test the defence that they name?

Each case removes exactly one defence and runs the attack again. The scenario must now fail. A test
suite that stays green without the defence would prove nothing.
"""

from __future__ import annotations

import dataclasses

import pytest

from trustmesh import verifier
from trustmesh.gateway import server
from trustmesh.policy import ALLOW, Policy
from trustmesh.sim import scenarios
from trustmesh.sim.lab import Lab
from trustmesh.sim.scenarios import SCENARIOS
from trustmesh.store import Store


def without_reason(*codes: str):
    """Make the verifier ignore some findings and call the claim good."""
    genuine = verifier.appraise

    def lenient(*args, **kwargs):
        verdict = genuine(*args, **kwargs)
        if not {r.code for r in verdict.reasons} & set(codes):
            return verdict
        result = dataclasses.replace(verdict.result, vector={0: 2, 1: 2, 2: 3}, reasons=())
        return dataclasses.replace(verdict, result=result, reasons=())

    return lenient


def _token_works_forever(monkeypatch):
    genuine = Store.consume_token

    def reuse(self, token, device_id, now):
        self._db.execute("UPDATE tokens SET used_at = NULL")
        self._db.execute("UPDATE devices SET name = name || '-old'")
        return genuine(self, token, device_id, now)

    monkeypatch.setattr(Store, "consume_token", reuse)


CASES = {
    "single-use tokens": ("stolen-token", _token_works_forever),
    "nonce check": ("replay", lambda m: m.setattr(verifier, "appraise", without_reason("evidence.replayed"))),
    "measured hash check": ("tampered", lambda m: m.setattr(verifier, "appraise", without_reason("firmware.unknown"))),
    "certified hash": ("forged-measurement", lambda m: m.setattr(verifier, "appraise", without_reason("firmware.unknown", "firmware.measurement_forged"))),
    "minimum version": ("downgrade", lambda m: m.setattr(verifier, "appraise", without_reason("firmware.rollback"))),
    "continuity chain": ("clone", lambda m: m.setattr(verifier, "appraise", without_reason("identity.clone_suspected"))),
    "debug fuse check": ("debug-port", lambda m: m.setattr(verifier, "appraise", without_reason("config.debug_enabled"))),
    "role policy": ("lateral-movement", lambda m: m.setattr(Policy, "may_request", lambda *a: ALLOW)),
    "rate limit": ("flood", lambda m: m.setattr(server.TokenBucket, "take", lambda self: True)),
    "plausibility check": ("flood", lambda m: m.setattr(Policy, "implausible", lambda *a: None)),
}  # fmt: skip


@pytest.mark.parametrize("defence", CASES)
async def test_attack_succeeds_without_the_defence(defence, monkeypatch):
    name, remove = CASES[defence]
    remove(monkeypatch)
    monkeypatch.setattr(scenarios._until, "__defaults__", (2,))  # the wait will be in vain: keep it short
    lab = await Lab.start(interval=0.2)
    try:
        report = await SCENARIOS[name].run(lab)
        failed = [c.text for c in report.checks if not c.passed]
        assert failed, f"{name} still passes without the {defence}"
        assert "Scenario ran to the end" not in failed, report.checks[-1].observed
    finally:
        await lab.stop()

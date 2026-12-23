"""Every demonstration in the attack lab is also a test: the expected defence must be observed."""

from __future__ import annotations

import pytest

from trustmesh import keys
from trustmesh.sim.lab import Lab
from trustmesh.sim.scenarios import SCENARIOS


@pytest.mark.attack
@pytest.mark.parametrize("scenario", list(SCENARIOS.values()), ids=lambda s: s.id)
async def test_scenario(scenario):
    lab = await Lab.start(interval=0.2)
    try:
        await lab.join("front-door-lock", "smart-lock")
        report = await scenario.run(lab)
        assert report.passed, [f"{c.text}: {c.observed}" for c in report.checks if not c.passed]
        entries, _ = lab.platform.store.verify_audit(keys.load_public(lab.deployment.audit_pub_file))
        assert entries > 0
    finally:
        await lab.stop()

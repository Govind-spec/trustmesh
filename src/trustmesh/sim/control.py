"""Lets the dashboard start lab scenarios, one at a time."""

from __future__ import annotations

import asyncio

from ..errors import SecurityError
from .lab import Lab
from .scenarios import SCENARIOS


class ScenarioRunner:
    def __init__(self, lab: Lab, pace: float = 0.9):
        self._lab, self._pace = lab, pace
        self._task: asyncio.Task | None = None
        self._results: dict[str, bool] = {}

    def describe(self) -> dict:
        return {
            "running": self._task is not None and not self._task.done(),
            "results": self._results,
            "scenarios": [
                {"id": s.id, "title": s.title, "group": s.group, "attacker": s.attacker, "defence": s.defence}
                for s in SCENARIOS.values()
            ],
        }

    def run(self, scenario_id: str) -> None:
        if scenario_id not in SCENARIOS:
            raise SecurityError("lab.unknown", "No such scenario")
        if self._task is not None and not self._task.done():
            raise SecurityError("lab.busy", "Another scenario is still running")
        self._task = asyncio.create_task(self._play(scenario_id))

    async def _play(self, scenario_id: str) -> None:
        def emit(event: dict) -> None:
            self._lab.platform.hub.publish("scenario", event)

        report = await SCENARIOS[scenario_id].run(self._lab, emit=emit, pace=self._pace)
        self._results[scenario_id] = report.passed

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)

from __future__ import annotations

import pytest_asyncio

from trustmesh.sim.lab import Lab


@pytest_asyncio.fixture
async def lab():
    """A complete network on random loopback ports, removed afterwards."""
    running = await Lab.start(interval=0.2)
    yield running
    await running.stop()

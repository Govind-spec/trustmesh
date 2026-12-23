"""Fan-out of live events to dashboard connections."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from contextlib import contextmanager


class Hub:
    """A slow subscriber never blocks the gateway: when its queue is full it is told to resync."""

    def __init__(self, depth: int = 500):
        self._queues: set[asyncio.Queue] = set()
        self._depth = depth

    def publish(self, kind: str, data: object) -> None:
        for queue in self._queues:
            if queue.full():
                while not queue.empty():
                    queue.get_nowait()
                queue.put_nowait(("resync", {}))
            queue.put_nowait((kind, data))

    @contextmanager
    def subscribe(self) -> Iterator[asyncio.Queue]:
        queue: asyncio.Queue = asyncio.Queue(self._depth)
        self._queues.add(queue)
        try:
            yield queue
        finally:
            self._queues.discard(queue)

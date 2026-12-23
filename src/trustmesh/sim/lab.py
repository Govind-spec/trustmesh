"""A self-contained TrustMesh network: keys, gateway and a fleet of simulated devices.

The devices are separate network clients. They reach the gateway over real TLS connections on the
loopback interface and get no shortcut into it.
"""

from __future__ import annotations

import asyncio
import base64
import shutil
import tempfile
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path

from .. import keys
from ..device.agent import Agent, Endpoint
from ..device.soc import SimulatedSoC
from ..gateway.platform import Anchors, Platform
from ..gateway.server import Gateway, TlsFiles
from ..policy import Policy
from ..provision import Deployment, SignedRelease
from ..store import Device, Store


@dataclass(frozen=True)
class Product:
    model: str
    app: str  # also the role name


PRODUCTS = {
    "temperature-sensor": Product("TM-ENV-1", "temperature-sensor"),
    "air-quality-sensor": Product("TM-AIR-1", "air-quality-sensor"),
    "smart-lock": Product("TM-LOCK-1", "smart-lock"),
    "access-controller": Product("TM-GATE-1", "access-controller"),
    "camera": Product("TM-CAM-1", "camera"),
}

FLEET = [
    ("lobby-temp", "temperature-sensor"),
    ("server-room-temp", "temperature-sensor"),
    ("lab-air", "air-quality-sensor"),
    ("office-air", "air-quality-sensor"),
    ("front-door-lock", "smart-lock"),
    ("lab-door-lock", "smart-lock"),
    ("badge-reader", "access-controller"),
    ("dock-camera", "camera"),
]

_DAY = 86_400


def open_platform(deployment: Deployment, policy: Policy) -> Platform:
    """Wire up a gateway's core from the files that a gateway is allowed to have."""
    return Platform(
        Store(deployment.database_file, keys.load_private(deployment.audit_key_file)),
        policy,
        Anchors(
            manufacturer=deployment.manufacturer_cert,
            firmware_key=keys.load_public(deployment.firmware_pub_file),
            release_key=keys.load_public(deployment.release_pub_file),
        ),
        keys.load_private(deployment.verifier_key_file),
    )


def open_gateway(deployment: Deployment, platform: Platform, host: str, port: int) -> Gateway:
    tls = TlsFiles(
        deployment.gateway_cert_file, deployment.gateway_key_file, deployment.manufacturer_cert_file
    )
    return Gateway(platform, tls, host, port)


@dataclass
class Lab:
    deployment: Deployment
    platform: Platform
    gateway: Gateway
    interval: float = 2.0
    agents: dict[str, Agent] = field(default_factory=dict)
    releases: dict[str, dict[str, SignedRelease]] = field(default_factory=dict)
    _temporary: Path | None = None

    @classmethod
    async def start(
        cls, *, root: Path | None = None, port: int = 0, interval: float = 2.0, **policy_overrides
    ) -> Lab:
        """Create a fresh deployment in a temporary folder (or ``root``) and start its gateway."""
        temporary = None if root else Path(tempfile.mkdtemp(prefix="trustmesh-lab-"))
        deployment = Deployment.create(root or temporary / "deployment")
        platform = open_platform(deployment, Policy.load(**policy_overrides))
        gateway = open_gateway(deployment, platform, "127.0.0.1", port)
        await gateway.start()
        lab = cls(deployment, platform, gateway, interval, _temporary=temporary)
        now = int(time.time())
        for role, product in PRODUCTS.items():
            build = lab.deployment.build_release
            lab.releases[role] = {
                "1.0.0": build(product.model, product.app, "1.0.0", 1, notes="First release", released_at=now - 90 * _DAY),
                "1.1.0": build(product.model, product.app, "1.1.0", 2, notes="Fixes TM-2026-001", released_at=now - 20 * _DAY),
            }  # fmt: skip
            for signed in lab.releases[role].values():
                platform.publish_release(signed.manifest, signed.image)
            platform.raise_minimum(product.model, 2)
        return lab

    async def stop(self) -> None:
        await asyncio.gather(*(agent.stop() for agent in self.agents.values()))
        await self.gateway.stop()
        self.platform.store.close()
        if self._temporary:
            shutil.rmtree(self._temporary, ignore_errors=True)

    # --- building blocks for scenarios ---------------------------------------------------------

    @property
    def endpoint(self) -> Endpoint:
        return Endpoint("127.0.0.1", self.gateway.port, self.deployment.mesh_cert_file)

    def current(self, role: str) -> SignedRelease:
        """The newest release that the gateway still accepts for this product."""
        latest = self.platform.catalogue(PRODUCTS[role].model).latest
        return next(r for r in self.releases[role].values() if r.info.digest == latest.fwid)

    def chip(self, role: str, version: str | None = None, **fuses) -> SimulatedSoC:
        signed = self.releases[role][version] if version else self.current(role)
        return SimulatedSoC.manufacture(self.deployment, PRODUCTS[role].model, signed.image, **fuses)

    def token(self, name: str, role: str) -> bytes:
        return base64.urlsafe_b64decode(self.platform.issue_token(name, role))

    def device(self, name: str) -> Device | None:
        return next((d for d in self.platform.store.devices() if d.name == name), None)

    async def join(
        self, name: str, role: str, *, soc: SimulatedSoC | None = None, agent: type[Agent] = Agent, wait=True
    ) -> Agent:
        """Enroll and start one device."""
        await self.discard(name)
        chip = soc or self.chip(role)
        running = agent(chip, self.endpoint, token=self.token(name, role), interval=self.interval)
        self.agents[name] = running.start()
        if wait:
            await running.wait_for(lambda s: s.state != "" or s.error != "")
        return running

    async def discard(self, name: str) -> None:
        """Remove what an earlier run of a scenario left behind, including revoked records."""
        if agent := self.agents.pop(name, None):
            await agent.stop()
        if device := self.device(name):
            self.platform._forget(device)

    async def start_fleet(self) -> None:
        await asyncio.gather(*(self.join(name, role) for name, role in FLEET))


@dataclass
class Check:
    text: str
    passed: bool
    observed: str


@dataclass
class Report:
    """The outcome of one scenario. ``passed`` means that every expected defence was observed."""

    id: str
    title: str
    steps: list[dict] = field(default_factory=list)
    checks: list[Check] = field(default_factory=list)
    seconds: float = 0.0
    detection_ms: float | None = None

    @property
    def passed(self) -> bool:
        return bool(self.checks) and all(c.passed for c in self.checks)


Emit = Callable[[dict], None]


class Narrator:
    """Records what a scenario does and shows it live. ``pace`` adds time to read along."""

    def __init__(self, report: Report, emit: Emit, pace: float):
        self.report, self._emit, self._pace = report, emit, pace
        self._paused = 0.0

    def clock(self) -> float:
        """A stopwatch that stands still during presentation pauses, so timings stay honest."""
        return time.perf_counter() - self._paused

    def ms(self, since: float) -> float:
        return (self.clock() - since) * 1000

    async def _pause(self, seconds: float) -> None:
        started = time.perf_counter()
        await asyncio.sleep(seconds)
        self._paused += time.perf_counter() - started

    async def say(self, actor: str, text: str) -> None:
        step = {"actor": actor, "text": text}
        self.report.steps.append(step)
        self._emit({"id": self.report.id, "type": "step", **step})
        await self._pause(self._pace)

    async def check(self, text: str, passed: bool, observed: object) -> None:
        check = Check(text, bool(passed), str(observed))
        self.report.checks.append(check)
        self._emit(
            {
                "id": self.report.id,
                "type": "check",
                "text": text,
                "passed": check.passed,
                "observed": check.observed,
            }
        )
        await self._pause(self._pace / 2)


@dataclass(frozen=True)
class Scenario:
    id: str
    title: str
    group: str  # legitimate | unauthorized | tampered | misuse
    attacker: str  # what the attacker has
    defence: str  # which mechanism must stop it
    play: Callable[[Lab, Narrator], Awaitable[float | None]]

    async def run(self, lab: Lab, *, emit: Emit = lambda _: None, pace: float = 0.0) -> Report:
        report = Report(self.id, self.title)
        started = time.perf_counter()
        emit({"id": self.id, "type": "start", "title": self.title})
        try:
            async with asyncio.timeout(120):
                report.detection_ms = await self.play(lab, Narrator(report, emit, pace))
        except Exception as exc:  # a crash or a hang is a failed scenario, never a passed one
            crash = Check("Scenario ran to the end", False, repr(exc))
            report.checks.append(crash)
            emit({"id": self.id, "type": "check", **vars(crash)})
        report.seconds = time.perf_counter() - started
        emit(
            {
                "id": self.id,
                "type": "end",
                "passed": report.passed,
                "seconds": round(report.seconds, 2),
                "detection_ms": report.detection_ms and round(report.detection_ms, 1),
            }
        )
        return report

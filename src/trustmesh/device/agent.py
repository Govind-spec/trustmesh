"""The software that runs on a device: connect, prove yourself, then do your job.

The attack scenarios subclass :class:`Agent` and override single steps, so an attacker always speaks
the real protocol to the real gateway.
"""

from __future__ import annotations

import asyncio
import contextlib
import random
import ssl
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from .. import release, wire
from ..errors import DecodeError, SecurityError
from ..evidence import (
    DEBUG_DISABLED_SINCE_BOOT,
    DEBUG_ENABLED,
    Evidence,
    channel_binding,
    continuity_next,
)
from ..keys import fingerprint, private_pem, write_secret
from ..pki import GATEWAY_NAME
from ..provision import read_payload
from ..wire import Msg, need
from .soc import Booted, SimulatedSoC


@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int
    mesh_ca: Path


@dataclass
class Status:
    """What the device knows about its own standing. Scenarios and tests wait on this."""

    connected: bool = False
    state: str = ""
    score: int = 0
    reasons: tuple[str, ...] = ()
    attestations: int = 0
    error: str = ""
    firmware_error: str = ""


def client_context(booted: Booted, mesh_ca: Path) -> ssl.SSLContext:
    """TLS 1.3 client that trusts only the mesh CA and authenticates with the Alias key."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(mesh_ca)
    ctx.verify_flags |= ssl.VERIFY_X509_STRICT
    ctx.set_alpn_protocols([wire.ALPN])
    # Python's ssl module can only load keys from files. They exist for a moment, owner-readable.
    with tempfile.TemporaryDirectory(prefix="trustmesh-") as folder:
        cert, key = Path(folder) / "chain.pem", Path(folder) / "alias.key"
        cert.write_text(
            ssl.DER_cert_to_PEM_cert(booted.alias_cert) + ssl.DER_cert_to_PEM_cert(booted.device_cert)
        )
        write_secret(key, private_pem(booted.alias_key))
        ctx.load_cert_chain(cert, key)
    return ctx


class Reboot(Exception):  # noqa: N818 - control flow, not an error
    """New firmware was installed: go through the boot ROM again."""


class Agent:
    def __init__(self, soc: SimulatedSoC, endpoint: Endpoint, *, token: bytes | None = None, interval=2.0):
        self.soc = soc
        self.endpoint = endpoint
        self.interval = interval
        self.status = Status()
        self.changed = asyncio.Condition()
        self.locked = True
        self._token = token
        self._acks: dict[int, asyncio.Future] = {}
        self._next_id = 0
        self._task: asyncio.Task | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._download: tuple[bytes, bytearray] | None = None
        self._value = random.random()
        self.booted: Booted | None = None
        self.certificate_seen = b""

    # --- control -----------------------------------------------------------------------------

    @property
    def task(self) -> asyncio.Task | None:
        """The running agent. It ends by itself only after a refusal that is final."""
        return self._task

    def start(self) -> Agent:
        self._task = asyncio.create_task(self.run())
        return self

    async def stop(self) -> None:
        """Cancel until it is over: before Python 3.12, wait_for() can lose a cancellation."""
        while self._task and not self._task.done():
            self._task.cancel()
            await asyncio.wait({self._task}, timeout=0.5)
        self._task = None

    async def _notify(self) -> None:
        async with self.changed:
            self.changed.notify_all()

    async def wait_for(self, predicate, timeout: float = 10) -> bool:
        """Wait until ``predicate(self.status)`` holds. Returns False on timeout."""
        async with self.changed:
            try:
                await asyncio.wait_for(self.changed.wait_for(lambda: predicate(self.status)), timeout)
                return True
            except TimeoutError:
                return False

    async def run(self) -> None:
        delay = 0.5
        while True:
            try:
                self.booted = self.soc.boot()
                await self._session()
            except Reboot:
                delay = 0.1
            except SecurityError as exc:
                self.status.error = exc.code
                delay = min(delay * 2, 30)
            except (OSError, EOFError, TimeoutError) as exc:
                # keep the gateway's own explanation if it sent one before closing
                self.status.error = self.status.error or getattr(exc, "reason", None) or type(exc).__name__
                delay = min(delay * 2, 30)
            self.status.connected, self.status.state = False, ""
            await self._notify()
            if self.status.error in ("identity.revoked", "enrollment.unregistered", "enrollment.bad_token"):
                return  # asking again will not help
            await asyncio.sleep(delay)

    # --- one connection ----------------------------------------------------------------------

    async def _session(self) -> None:
        reader, writer = await asyncio.open_connection(
            self.endpoint.host,
            self.endpoint.port,
            ssl=client_context(self.booted, self.endpoint.mesh_ca),
            server_hostname=GATEWAY_NAME,
            ssl_handshake_timeout=10,
        )
        self._writer = writer
        self.certificate_seen = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        worker = None
        try:
            hello = {"device_cert": self.booted.device_cert}
            if self._token:
                hello["token"] = self._token
            self.send(Msg.HELLO, hello)
            self.status.connected, self.status.state, self.status.error = True, "", ""
            worker = asyncio.create_task(self._work())
            while True:
                kind, body = await wire.read(reader)
                await self._handle(kind, body)
                await writer.drain()
        finally:
            if worker:
                worker.cancel()
            for future in self._acks.values():
                future.cancel()
            self._acks.clear()
            self._writer = None
            writer.close()
            with contextlib.suppress(OSError, TimeoutError):  # never CancelledError: stop() relies on it
                await asyncio.wait_for(writer.wait_closed(), 2)

    def send(self, kind: Msg, body: dict) -> None:
        if self._writer is None or self._writer.is_closing():
            raise ConnectionError("not connected")
        self._writer.write(wire.pack(kind, body))

    async def _handle(self, kind: Msg, body: dict) -> None:
        if kind is Msg.CHALLENGE:
            await self._answer(need(body, "nonce", bytes), need(body, "session", bytes))
        elif kind is Msg.RESULT:
            await self._on_result(body)
        elif kind is Msg.ACK:
            future = self._acks.pop(need(body, "id", int), None)
            if future and not future.done():
                future.set_result((need(body, "ok", bool), need(body, "code", str)))
        elif kind is Msg.COMMAND:
            done = self.execute(need(body, "action", str))
            self.send(Msg.COMMAND_DONE, {"id": need(body, "id", int), "ok": done})
        elif kind is Msg.FW_OFFER:
            self._on_offer(need(body, "manifest", bytes))
        elif kind is Msg.FW_CHUNK:
            await self._on_chunk(need(body, "offset", int), need(body, "data", bytes))
        elif kind is Msg.ERROR:
            self.status.error = need(body, "code", str)
            await self._notify()
            raise SecurityError(self.status.error, need(body, "message", str))
        else:
            raise DecodeError(f"{kind.name} is not a gateway message")

    # --- attestation -------------------------------------------------------------------------

    def make_evidence(self, nonce: bytes, session: bytes) -> bytes:
        """Build and sign evidence about this boot. The Alias key is the same key that TLS used."""
        b = self.booted
        return Evidence(
            nonce=nonce,
            ueid=b.ueid,
            model=self.soc.model,
            uptime=int(time.monotonic()),
            debug=DEBUG_DISABLED_SINCE_BOOT if b.debug_disabled else DEBUG_ENABLED,
            boot_count=b.boot_count,
            boot_seed=b.boot_seed,
            software=read_payload(b.payload).get("app", "?"),
            version=b.version,
            firmware=b.fwid,
            binding=channel_binding(self.certificate_seen, fingerprint(b.alias_key.public_key()), session),
            continuity=self.soc.continuity,
            boot=b.config,
        ).sign(b.alias_key)

    async def _answer(self, nonce: bytes, session: bytes) -> None:
        if self._token:  # both sides start the continuity chain from the enrollment token
            self.soc.enroll_with(self._token)
            self._token = None
        evidence = self.make_evidence(nonce, session)
        self._pending = (nonce, evidence)
        self.send(Msg.EVIDENCE, {"evidence": evidence})

    async def _on_result(self, body: dict) -> None:
        if need(body, "advance", bool):
            self.soc.continuity = continuity_next(self.soc.continuity, *self._pending)
            self.soc.save()  # store first, acknowledge second
            self.send(Msg.RESULT_ACK, {})
        self.status.state = need(body, "state", str)
        self.status.score = need(body, "score", int)
        self.status.reasons = tuple(need(body, "reasons", list))
        self.status.attestations += 1
        if self.status.state == "trusted":
            self.soc.confirm()
        await self._notify()

    # --- firmware update ---------------------------------------------------------------------

    def _on_offer(self, manifest: bytes) -> None:
        try:
            release.verify(manifest, self.soc.release_key)
        except SecurityError as exc:
            self.status.firmware_error = exc.code
            self.send(Msg.FW_STATUS, {"ok": False, "code": exc.code})
            return
        self._download = (manifest, bytearray())
        self.send(Msg.FW_PULL, {"offset": 0})

    async def _on_chunk(self, offset: int, data: bytes) -> None:
        if self._download is None or offset != len(self._download[1]) or not data:
            raise DecodeError("unexpected firmware chunk")
        manifest, buffer = self._download
        size = release.verify(manifest, self.soc.release_key).size
        buffer += data
        if len(buffer) < size:
            self.send(Msg.FW_PULL, {"offset": len(buffer)})
            return
        self._download = None
        try:
            self.soc.install(bytes(buffer), manifest)
        except SecurityError as exc:
            self.status.firmware_error = exc.code
            self.send(Msg.FW_STATUS, {"ok": False, "code": exc.code})
            return
        self.send(Msg.FW_STATUS, {"ok": True, "code": "firmware.installed"})
        await self._writer.drain()
        raise Reboot

    # --- application -------------------------------------------------------------------------

    async def _ask(self, kind: Msg, body: dict, timeout: float = 8) -> tuple[bool, str]:
        self._next_id += 1
        future = asyncio.get_running_loop().create_future()
        self._acks[self._next_id] = future
        self.send(kind, {"id": self._next_id, **body})
        try:
            return await asyncio.wait_for(future, timeout)
        except asyncio.CancelledError:
            if future.cancelled():  # the connection closed before the answer came
                return False, "connection.closed"
            raise

    async def publish(self, topic: str, data: dict) -> tuple[bool, str]:
        return await self._ask(Msg.TELEMETRY, {"topic": topic, "data": data})

    async def request(self, target: str, action: str) -> tuple[bool, str]:
        return await self._ask(Msg.REQUEST, {"target": target, "action": action})

    def execute(self, action: str) -> bool:
        if action in ("lock.lock", "lock.unlock"):
            self.locked = action == "lock.lock"
            return True
        return False

    def reading(self) -> tuple[str, dict] | None:
        """One plausible sample for whatever application the firmware contains."""
        self._value = min(1.0, max(0.0, self._value + random.uniform(-0.06, 0.06)))
        v = self._value
        return {
            "temperature-sensor": ("env.temperature", {"celsius": round(19 + 6 * v, 2)}),
            "air-quality-sensor": (
                "env.air",
                {"co2_ppm": round(420 + 600 * v), "pm25": round(3 + 14 * v, 1)},
            ),
            "smart-lock": ("lock.state", {"locked": int(self.locked), "battery": round(70 + 25 * v)}),
            "access-controller": ("access.state", {"badge_reads": round(40 * v)}),
            "camera": ("camera.motion", {"events": round(12 * v)}),
        }.get(read_payload(self.booted.payload).get("app"))

    async def _work(self) -> None:
        """The device's normal job. It keeps trying in every state; the gateway decides what gets in."""
        with contextlib.suppress(ConnectionError, TimeoutError):
            await self.wait_for(lambda s: s.state != "", 30)  # attested on *this* connection
            while True:
                if sample := self.reading():
                    await self.publish(*sample)
                await asyncio.sleep(self.interval * random.uniform(0.8, 1.2))

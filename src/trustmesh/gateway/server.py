"""Device-facing server: TLS 1.3 with mutual authentication, and one session object per device.

This is the policy enforcement point. A device reaches the application protocol only after its
certificate chain has been verified, and reaches anything useful only after it has been attested.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import secrets
import socket
import ssl
import time
from dataclasses import dataclass
from pathlib import Path

from .. import wire
from ..errors import DecodeError, SecurityError
from ..pki import verify_device_chain
from ..verifier import Challenge
from ..wire import Msg, need
from .platform import FIRMWARE_FIXABLE, Platform

log = logging.getLogger("trustmesh.gateway")

# Ignore unknown critical extensions *in OpenSSL only*. DICE says TcbInfo should be critical and OpenSSL
# cannot parse it; pki.verify_device_chain() handles it and rejects every other critical extension.
_X509_V_FLAG_IGNORE_CRITICAL = 0x10

_TLS_REASONS = {
    "CERTIFICATE_VERIFY_FAILED": "Certificate was not issued by a trusted manufacturer",
    "PEER_DID_NOT_RETURN_A_CERTIFICATE": "No device certificate was presented",
    "UNSUPPORTED_PROTOCOL": "Only TLS 1.3 is accepted",
    "HTTP_REQUEST": "Plaintext HTTP on the device port",
    "WRONG_VERSION_NUMBER": "Plaintext or non-TLS traffic on the device port",
    "ConnectionAbortedError": "TLS handshake took too long",
}


@dataclass(frozen=True)
class TlsFiles:
    certificate: Path
    key: Path
    manufacturer_ca: Path

    def context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(self.certificate, self.key)
        ctx.load_verify_locations(self.manufacturer_ca)
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.verify_flags |= ssl.VERIFY_X509_STRICT | _X509_V_FLAG_IGNORE_CRITICAL
        ctx.num_tickets = 0  # no resumption: every connection proves possession of the Alias key
        ctx.set_alpn_protocols([wire.ALPN])
        return ctx


class TokenBucket:
    def __init__(self, rate: float, burst: float):
        self.rate, self.burst = rate, burst
        self._level, self._at = burst, time.monotonic()

    def take(self) -> bool:
        now = time.monotonic()
        self._level = min(self.burst, self._level + (now - self._at) * self.rate)
        self._at = now
        if self._level < 1:
            return False
        self._level -= 1
        return True


class Session:
    """One authenticated connection. Every message handler starts from the platform's current state."""

    def __init__(self, gateway: Gateway, reader, writer, peer: str, leaf: bytes):
        self._gateway = gateway
        self._platform = gateway.platform
        self._reader, self._writer = reader, writer
        self._peer, self._leaf = peer, leaf
        self._session_id = secrets.token_bytes(16)
        self._challenge: Challenge | None = None
        self._answered, self._reattest = asyncio.Event(), asyncio.Event()
        self._attested = False
        self._offer: bytes | None = None
        self._commands: dict[int, asyncio.Future] = {}
        self._next_command = 0
        self._tasks: set[asyncio.Task] = set()
        policy = self._platform.policy
        self._bucket = TokenBucket(policy.telemetry_per_second, policy.telemetry_burst)
        self._flood_reported = 0.0
        self.device_id = ""

    # --- lifecycle ---------------------------------------------------------------------------

    async def run(self) -> None:
        policy = self._platform.policy
        kind, hello = await asyncio.wait_for(
            wire.read(self._reader, wire.MAX_FRAME_UNATTESTED), policy.handshake_timeout
        )
        if kind is not Msg.HELLO:
            raise DecodeError("expected HELLO")
        token = need(hello, "token", bytes, max_len=64) if "token" in hello else None
        identity = verify_device_chain(
            self._leaf,
            need(hello, "device_cert", bytes, max_len=2048),
            self._platform.anchors.manufacturer,
        )
        self.device_id = self._platform.admit(identity, token).id
        self._platform.attach(self.device_id, self, self._peer, identity)
        self._gateway.sessions[self.device_id] = self
        try:
            self._spawn(self._attest_forever())
            while True:
                limit = wire.MAX_FRAME if self._attested else wire.MAX_FRAME_UNATTESTED
                kind, body = await wire.read(self._reader, limit)
                self._handle(kind, body)
                await self._drain()
        except DecodeError as exc:
            self._platform.incident(self.device_id, "protocol.violation", str(exc))
            raise
        finally:
            for task in self._tasks:
                task.cancel()
            for future in self._commands.values():
                future.cancel()
            if self._gateway.sessions.get(self.device_id) is self:
                del self._gateway.sessions[self.device_id]
            self._platform.detach(self.device_id, self)

    def _spawn(self, coro) -> None:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _drain(self) -> None:
        """A device that stops reading must not make the gateway buffer without limit."""
        try:
            await asyncio.wait_for(self._writer.drain(), self._platform.policy.challenge_lifetime)
        except TimeoutError:
            self.close("session.stalled", "Device stopped reading")

    def send(self, kind: Msg, body: dict) -> None:
        if not self._writer.is_closing():
            self._writer.write(wire.pack(kind, body))

    def close(self, code: str, message: str) -> None:
        self.send(Msg.ERROR, {"code": code, "message": message})
        self._writer.close()

    # --- attestation -------------------------------------------------------------------------

    def request_attestation(self) -> None:
        self._reattest.set()

    async def _attest_forever(self) -> None:
        """Continuous verification: challenge, wait for the answer, sleep, repeat."""
        policy = self._platform.policy
        while True:
            self._reattest.clear()
            self._answered.clear()
            self._challenge = Challenge(
                nonce=os.urandom(32),
                session=self._session_id,
                gateway_cert=self._gateway.certificate_der,
                issued_at=self._platform.clock(),
                lifetime=policy.challenge_lifetime,
            )
            self.send(
                Msg.CHALLENGE,
                {
                    "nonce": self._challenge.nonce,
                    "session": self._session_id,
                    "lifetime": int(policy.challenge_lifetime),
                },
            )
            try:
                await asyncio.wait_for(self._answered.wait(), policy.challenge_lifetime)
            except TimeoutError:
                self._platform.incident(
                    self.device_id, "attestation.timeout", "No answer to the attestation challenge"
                )
                self.close("attestation.timeout", "No answer to the attestation challenge")
                return
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._reattest.wait(), policy.result_lifetime * policy.reattest_at)

    def _on_evidence(self, body: dict) -> None:
        # Take the challenge out first. A nonce is good for one answer, right or wrong.
        challenge, self._challenge = self._challenge, None
        if challenge is None:
            raise DecodeError("evidence without a challenge")
        device, appraisal, token = self._platform.appraise(
            self.device_id, need(body, "evidence", bytes, max_len=4096), challenge
        )
        self._attested = True
        self._answered.set()
        self.send(
            Msg.RESULT,
            {
                "state": str(device.state),
                "score": self._platform.runtime(device.id).score.total,
                "reasons": [r.code for r in appraisal.reasons],
                "advance": appraisal.continuity_used is not None,
                "ear": token,
            },
        )
        if any(r.code in FIRMWARE_FIXABLE for r in appraisal.reasons) and self._offer is None:
            with contextlib.suppress(SecurityError):  # nothing newer to offer
                self._platform.offer_update(self.device_id)

    # --- messages ----------------------------------------------------------------------------

    def _handle(self, kind: Msg, body: dict) -> None:
        if kind is Msg.EVIDENCE:
            self._on_evidence(body)
        elif not self._attested:
            raise DecodeError(f"{kind.name} before attestation")
        elif kind is Msg.RESULT_ACK:
            self._platform.acknowledge(self.device_id)
        elif kind is Msg.TELEMETRY:
            self._on_telemetry(body)
        elif kind is Msg.REQUEST:
            self._on_request(body)
        elif kind is Msg.COMMAND_DONE:
            future = self._commands.pop(need(body, "id", int), None)
            if future and not future.done():
                future.set_result(need(body, "ok", bool))
        elif kind is Msg.FW_PULL:
            self._on_firmware_pull(body)
        elif kind is Msg.FW_STATUS:
            self._on_firmware_status(body)
        else:
            raise DecodeError(f"{kind.name} is not a device message")

    def _ack(self, body: dict, ok: bool, code: str, message: str) -> None:
        self.send(Msg.ACK, {"id": need(body, "id", int), "ok": ok, "code": code, "message": message})

    def _on_telemetry(self, body: dict) -> None:
        topic, data = need(body, "topic", str, max_len=64), need(body, "data", dict)
        if not self._bucket.take():
            now = time.monotonic()
            if now - self._flood_reported > 1:  # one incident per second, not one per message
                self._flood_reported = now
                self._platform.incident(
                    self.device_id, "telemetry.rate_limited", "Sending faster than the policy allows"
                )
            self._ack(body, False, "telemetry.rate_limited", "Too many messages")
            return
        decision = self._platform.telemetry(self.device_id, topic, data)
        self._ack(body, decision.allow, decision.code, decision.message)

    def _on_request(self, body: dict) -> None:
        target, action = need(body, "target", str, max_len=64), need(body, "action", str, max_len=64)
        need(body, "id", int)
        if not self._bucket.take():
            self._ack(body, False, "telemetry.rate_limited", "Too many messages")
            return
        decision, target_id = self._platform.authorize_request(self.device_id, target, action)
        if not decision.allow:
            self._ack(body, False, decision.code, decision.message)
            return
        self._spawn(self._forward(body, action, self._gateway.sessions.get(target_id)))

    async def _forward(self, body: dict, action: str, target: Session | None) -> None:
        source = self._platform.store.device(self.device_id).name
        done = target is not None and await target.command(action, source)
        self._ack(
            body,
            done,
            "command.done" if done else "command.failed",
            "Done" if done else "Target did not confirm the command",
        )

    async def command(self, action: str, source: str) -> bool:
        """Deliver an authorized command to this device and wait for its confirmation."""
        self._next_command += 1
        number, future = self._next_command, asyncio.get_running_loop().create_future()
        self._commands[number] = future
        self.send(Msg.COMMAND, {"id": number, "action": action, "source": source})
        try:
            return await asyncio.wait_for(future, 5)
        except (TimeoutError, asyncio.CancelledError):
            return False
        finally:
            self._commands.pop(number, None)

    # --- firmware ----------------------------------------------------------------------------

    def offer(self, fwid: bytes) -> None:
        manifest = next(man for f, _, man, _ in self._platform.store.releases() if f == fwid)
        self._offer = fwid
        self.send(Msg.FW_OFFER, {"manifest": manifest})

    def _on_firmware_pull(self, body: dict) -> None:
        offset = need(body, "offset", int)
        image = self._platform.store.image(self._offer) if self._offer else None
        if image is None or not 0 <= offset < len(image):
            raise DecodeError("firmware request outside the current offer")
        self.send(Msg.FW_CHUNK, {"offset": offset, "data": image[offset : offset + wire.CHUNK]})

    def _on_firmware_status(self, body: dict) -> None:
        ok, code = need(body, "ok", bool), need(body, "code", str, max_len=64)
        self._offer = None
        self._platform.log(
            "firmware.installed" if ok else "firmware.refused_by_device",
            "good" if ok else "warning",
            self.device_id,
            code=code,
            message="Device verified the image and will reboot" if ok else "Device refused the image",
        )


class Gateway:
    def __init__(self, platform: Platform, tls: TlsFiles, host: str = "127.0.0.1", port: int = 8443):
        self.platform = platform
        self.host, self.port = host, port
        self.sessions: dict[str, Session] = {}
        self.certificate_der = ssl.PEM_cert_to_DER_cert(tls.certificate.read_text())
        self._tls = tls.context()
        self._socket: socket.socket | None = None
        self._tasks: set[asyncio.Task] = set()
        self._pending = 0
        self._reject_log = TokenBucket(rate=2, burst=20)
        self.last_rejection = ""  # also set when the audit log suppresses the entry
        self._suppressed = 0

    async def start(self) -> None:
        family = socket.AF_INET6 if ":" in self.host else socket.AF_INET
        self._socket = socket.create_server((self.host, self.port), family=family, backlog=128)
        self._socket.setblocking(False)
        self.port = self._socket.getsockname()[1]
        self._spawn(self._accept())
        self._spawn(self._tick())
        log.info("devices: tls://%s:%d", self.host, self.port)

    async def stop(self) -> None:
        for task in list(self._tasks):
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        if self._socket:
            self._socket.close()

    def _spawn(self, coro) -> None:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _tick(self) -> None:
        while True:
            await asyncio.sleep(1)
            self.platform.tick()

    async def _accept(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            conn, address = await loop.sock_accept(self._socket)
            if self._pending >= self.platform.policy.pending_connections:
                conn.close()  # unauthenticated clients cannot use up memory or file descriptors
                self._rejected(address[0], "connection.limit", "Too many unauthenticated connections")
                continue
            self._spawn(self._serve(conn, f"{address[0]}:{address[1]}"))

    def _rejected(self, peer: str, kind: str, message: str) -> None:
        """Log a refused stranger, but never let strangers fill the audit log."""
        self.platform.counters["connection.rejected"] += 1
        self.last_rejection = message
        if self._reject_log.take():
            extra = {"suppressed": self._suppressed} if self._suppressed else {}
            self._suppressed = 0
            self.platform.log(kind, "warning", None, peer=peer, message=message, **extra)
        else:
            self._suppressed += 1

    async def _serve(self, conn: socket.socket, peer: str) -> None:
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader(limit=wire.MAX_FRAME * 2)
        protocol = asyncio.StreamReaderProtocol(reader)
        self._pending += 1
        try:
            transport, _ = await loop.connect_accepted_socket(
                lambda: protocol,
                conn,
                ssl=self._tls,
                ssl_handshake_timeout=self.platform.policy.handshake_timeout,
            )
        except (OSError, TimeoutError) as exc:  # ssl.SSLError is an OSError
            reason = getattr(exc, "reason", None) or type(exc).__name__
            self._rejected(peer, "tls.rejected", _TLS_REASONS.get(reason, f"TLS handshake failed: {reason}"))
            conn.close()
            return
        finally:
            self._pending -= 1
        writer = asyncio.StreamWriter(transport, protocol, reader, loop)
        leaf = transport.get_extra_info("ssl_object").getpeercert(binary_form=True)
        session = Session(self, reader, writer, peer, leaf)
        try:
            await session.run()
        except SecurityError as exc:
            if (
                not session.device_id
                and exc.code.startswith(("decode.", "identity."))
                and (exc.code != "identity.revoked")
            ):
                self._rejected(peer, exc.code, str(exc))  # admit() logs its own refusals
            session.close(exc.code, str(exc))
        except (OSError, EOFError, TimeoutError):
            pass  # the peer went away
        finally:
            writer.close()
            with contextlib.suppress(OSError, TimeoutError, asyncio.CancelledError):
                await asyncio.wait_for(writer.wait_closed(), 2)

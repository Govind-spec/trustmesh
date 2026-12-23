"""One legitimate device and every attack that TrustMesh claims to handle.

Each scenario runs against the live gateway through the network. The dashboard, ``trustmesh demo``, the
test suite and the benchmark all run these same functions, so what the demo shows is what was tested.
A scenario returns the time from the first malicious act to the defence, in milliseconds.
"""

from __future__ import annotations

import asyncio
import contextlib
import copy
import ssl
import tempfile
import time
from pathlib import Path

from .. import firmware, keys
from ..device.agent import Agent, Endpoint
from ..device.soc import Fuses, SimulatedSoC
from ..errors import SecurityError
from ..provision import Deployment, firmware_payload
from ..sim.lab import PRODUCTS, Lab, Narrator, Scenario


async def _until(condition, timeout: float = 10) -> bool:
    """Poll the gateway's own view. The attacker's word about the outcome is not evidence."""
    deadline = time.perf_counter() + timeout
    while time.perf_counter() < deadline:
        if condition():
            return True
        await asyncio.sleep(0.005)
    return False


def _state(lab: Lab, name: str) -> str:
    device = lab.device(name)
    return str(device.state) if device else "not registered"


def _events(lab: Lab, kind: str, since: int) -> list:
    return [e for e in lab.platform.store.recent_audit(400) if e.kind == kind and e.seq > since]


def _mark(lab: Lab) -> int:
    recent = lab.platform.store.recent_audit(1)
    return recent[0].seq if recent else 0


def implant(role: str, version: str, **extra) -> bytes:
    """The genuine application with a backdoor compiled in. It still looks and behaves like the original."""
    return firmware_payload(PRODUCTS[role].app, version, implant="reverse-shell", **extra)


# --- legitimate ------------------------------------------------------------------------------------


async def legitimate(lab: Lab, n: Narrator) -> None:
    await n.say("operator", "Issues a one-time enrollment token for a new temperature sensor")
    agent = await lab.join("demo-sensor", "temperature-sensor")
    await n.say("device", "Boots, measures its firmware and connects with a DICE certificate over TLS 1.3")
    await n.check(
        "Attestation is accepted",
        await _until(lambda: _state(lab, "demo-sensor") == "trusted"),
        _state(lab, "demo-sensor"),
    )
    ok, code = await agent.publish("env.temperature", {"celsius": 21.5})
    await n.check("Its telemetry is accepted", ok, code)
    device = lab.device("demo-sensor")
    result = lab.platform.runtime(device.id).result
    await n.check("Assurance is reported honestly", result.assurance == 0, "AL0 simulated, no hardware claim")

    await lab.join("demo-lock", "smart-lock")
    controller = await lab.join("demo-reader", "access-controller")
    ok, code = await controller.request("demo-lock", "lock.unlock")
    await n.say("device", "A trusted badge reader asks the gateway to unlock a trusted door")
    await n.check("The authorized command reaches the lock", ok and not lab.agents["demo-lock"].locked, code)


# --- unauthorized ----------------------------------------------------------------------------------


async def counterfeit(lab: Lab, n: Narrator) -> float:
    await n.say("attacker", "Sets up a fake factory and makes a perfect copy of the product")
    before = lab.platform.counters["connection.rejected"]
    with tempfile.TemporaryDirectory() as folder:
        fake = Deployment.create(Path(folder) / "fake-factory")
        chip = SimulatedSoC.manufacture(
            fake, "TM-ENV-1", fake.build_release("TM-ENV-1", "temperature-sensor", "1.1.0", 2).image
        )
        agent = Agent(chip, lab.endpoint)
        started = n.clock()
        agent.start()
        refused = await _until(lambda: lab.platform.counters["connection.rejected"] > before)
        elapsed = n.ms(started)
        await agent.stop()
    reason = lab.gateway.last_rejection if refused else "not refused"
    await n.check("The TLS handshake is refused", refused and "trusted manufacturer" in reason, reason)
    await n.check(
        "The device never reached the protocol", agent.status.attestations == 0, "0 messages processed"
    )
    return elapsed


async def unregistered(lab: Lab, n: Narrator) -> float:
    await n.say("attacker", "Buys a genuine sensor and plugs it into the network without telling anyone")
    mark = _mark(lab)
    agent = Agent(lab.chip("temperature-sensor"), lab.endpoint)
    started = n.clock()
    agent.start()
    refused = await agent.wait_for(lambda s: s.error == "enrollment.unregistered")
    elapsed = n.ms(started)
    await agent.stop()
    await n.check("Identity is proven, access is still refused", refused, agent.status.error)
    await n.check(
        "The sighting is on record",
        bool(_events(lab, "enrollment.unregistered", mark)),
        "audit entry written",
    )
    return elapsed


async def stolen_token(lab: Lab, n: Narrator) -> float:
    await lab.discard("demo-token")
    token = lab.token("demo-token", "temperature-sensor")
    first = Agent(lab.chip("temperature-sensor"), lab.endpoint, token=token, interval=lab.interval)
    lab.agents["demo-token"] = first.start()
    await first.wait_for(lambda s: s.state == "trusted")
    await n.say("attacker", "Copies the enrollment token from the installer's notebook after it was used")
    thief = Agent(lab.chip("temperature-sensor"), lab.endpoint, token=token)
    started = n.clock()
    thief.start()
    refused = await thief.wait_for(lambda s: s.error == "enrollment.bad_token")
    elapsed = n.ms(started)
    await thief.stop()
    await n.check("The used token is refused", refused, thief.status.error)
    await n.check(
        "The first device is not affected", _state(lab, "demo-token") == "trusted", _state(lab, "demo-token")
    )
    return elapsed


async def legacy_client(lab: Lab, n: Narrator) -> float:
    async def attempt(context: ssl.SSLContext | None) -> None:
        with contextlib.suppress(OSError, TimeoutError):
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", lab.gateway.port, ssl=context), 5
            )
            writer.write(b"GET / HTTP/1.1\r\n\r\n")
            await asyncio.wait_for(reader.read(64), 5)
            writer.close()

    def insecure(maximum: ssl.TLSVersion) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        context.maximum_version = maximum
        return context

    await n.say("attacker", "Tries plaintext, then TLS 1.2, then TLS 1.3 without a device certificate")
    started = n.clock()
    for label, context, expected in (
        ("Plaintext", None, "Plaintext"),
        ("TLS 1.2", insecure(ssl.TLSVersion.TLSv1_2), "Only TLS 1.3"),
        ("TLS 1.3 without a certificate", insecure(ssl.TLSVersion.TLSv1_3), "No device certificate"),
    ):
        before = lab.platform.counters["connection.rejected"]
        await attempt(context)
        refused = await _until(lambda n=before: lab.platform.counters["connection.rejected"] > n, 3)
        reason = lab.gateway.last_rejection if refused else "not refused"
        await n.check(f"{label} is refused", refused and expected in reason, reason)
    return n.ms(started)


# --- tampered --------------------------------------------------------------------------------------


async def _run_tampered(lab: Lab, n: Narrator, name: str, agent: type[Agent], expected: str) -> float:
    role = "temperature-sensor"
    genuine = lab.current(role)
    chip = lab.chip(role)
    await lab.join(name, role, soc=chip)
    await n.check("The device starts out trusted", _state(lab, name) == "trusted", _state(lab, name))
    await n.say("attacker", "Opens the case, glitches secure boot and flashes a backdoored build")
    chip.flash = firmware.build(
        implant(role, genuine.info.version),
        version=genuine.info.version,
        security_counter=genuine.info.security_counter,
        model=chip.model,
        key=keys.generate(),  # the attacker does not have the build key
    )
    chip.glitched = True
    await lab.agents[name].stop()
    evil = agent(chip, lab.endpoint, interval=lab.interval)
    started = n.clock()
    lab.agents[name] = evil.start()
    caught = await _until(lambda: _state(lab, name) == "quarantined")
    elapsed = n.ms(started)
    device = lab.device(name)
    reasons = lab.platform.runtime(device.id).result.reasons
    await n.say("gateway", "Compares the hash that DICE certified with the signed releases")
    await n.check("The device is quarantined", caught, _state(lab, name))
    await n.check(f"The reason is {expected}", expected in reasons, ", ".join(reasons))
    ok, code = await evil.publish("env.temperature", {"celsius": 21.0})
    await n.check("Its telemetry is blocked", not ok, code)
    return elapsed


async def tampered(lab: Lab, n: Narrator) -> float:
    return await _run_tampered(lab, n, "demo-tampered", Agent, "firmware.unknown")


class LyingAgent(Agent):
    """Malicious firmware that reports the hash of the genuine firmware."""

    genuine_hash = b""

    def make_evidence(self, nonce: bytes, session: bytes) -> bytes:
        honest = self.booted
        self.booted = copy.copy(honest)
        object.__setattr__(self.booted, "fwid", self.genuine_hash)
        try:
            return super().make_evidence(nonce, session)
        finally:
            self.booted = honest


async def forged_measurement(lab: Lab, n: Narrator) -> float:
    liar = type("Liar", (LyingAgent,), {"genuine_hash": lab.current("temperature-sensor").info.digest})
    await n.say("attacker", "Teaches the implant to report the hash of the genuine firmware")
    return await _run_tampered(lab, n, "demo-liar", liar, "firmware.measurement_forged")


class ReplayingAgent(Agent):
    """Answers the first challenge honestly, then repeats that answer for ever."""

    recorded: bytes | None = None

    def make_evidence(self, nonce: bytes, session: bytes) -> bytes:
        if self.recorded is None:
            self.recorded = super().make_evidence(nonce, session)
        return self.recorded


async def replay(lab: Lab, n: Narrator) -> float:
    await lab.join("demo-replay", "temperature-sensor", agent=ReplayingAgent)
    await n.check(
        "The first, honest answer is accepted",
        _state(lab, "demo-replay") == "trusted",
        _state(lab, "demo-replay"),
    )
    await n.say("attacker", "Records that answer and sends it again when the gateway asks next time")
    device = lab.device("demo-replay")
    started = n.clock()
    lab.platform.reattest(device.id)
    caught = await _until(lambda: _state(lab, "demo-replay") == "quarantined")
    elapsed = n.ms(started)
    reasons = lab.platform.runtime(device.id).result.reasons
    await n.check("The old answer is recognised", "evidence.replayed" in reasons, ", ".join(reasons))
    await n.check("The device is quarantined", caught, _state(lab, "demo-replay"))
    return elapsed


async def borrowed_evidence(lab: Lab, n: Narrator) -> float:
    healthy = await lab.join("demo-healthy", "temperature-sensor")

    class Relay(Agent):
        """Infected device that forwards the gateway's challenge to a healthy one."""

        def make_evidence(self, nonce: bytes, session: bytes) -> bytes:
            return healthy.make_evidence(nonce, session)

    await n.say("attacker", "Lets an infected device forward each challenge to a healthy device")
    started = n.clock()
    await lab.join("demo-relay", "temperature-sensor", agent=Relay)
    caught = await _until(lambda: _state(lab, "demo-relay") == "quarantined")
    elapsed = n.ms(started)
    reasons = lab.platform.runtime(lab.device("demo-relay").id).result.reasons
    await n.check(
        "Evidence signed by another device is rejected", "cose.signature" in reasons, ", ".join(reasons)
    )
    await n.check("The infected device is quarantined", caught, _state(lab, "demo-relay"))
    await n.check(
        "The healthy device keeps its trust",
        _state(lab, "demo-healthy") == "trusted",
        _state(lab, "demo-healthy"),
    )
    return elapsed


async def downgrade(lab: Lab, n: Narrator) -> float:
    role, name = "temperature-sensor", "demo-downgrade"
    chip = lab.chip(role)
    agent = await lab.join(name, role, soc=chip)
    old = lab.releases[role]["1.0.0"]
    await n.say("attacker", "Pushes version 1.0.0: correctly signed, but with a known vulnerability")
    try:
        chip.install(old.image, old.manifest)
        refusal = "installed"
    except SecurityError as exc:
        refusal = exc.code
    await n.check("Layer 1: the device refuses it (rollback fuse)", refusal == "firmware.rollback", refusal)

    await n.say("attacker", "Writes the old image straight to flash and glitches the fuse check")
    await agent.stop()
    chip.flash, chip.glitched = old.image, True
    mark = _mark(lab)
    started = n.clock()
    returned = Agent(chip, lab.endpoint, interval=lab.interval)
    lab.agents[name] = returned.start()
    caught = await _until(
        lambda: any(e.device == lab.device(name).id for e in _events(lab, "state.quarantined", mark))
    )
    elapsed = n.ms(started)
    await n.check("Layer 2: the verifier detects the old security version", caught, "firmware.rollback")
    chip.glitched = False  # the glitch is a one-time act; the next boot is normal
    healed = await _until(lambda: _state(lab, name) == "trusted")
    await n.say("gateway", "Offers the current release over the quarantine lane")
    await n.check(
        "The device updates itself and earns trust again",
        healed,
        f"{_state(lab, name)}, {returned.booted.version}",
    )
    return elapsed


async def clone(lab: Lab, n: Narrator) -> float:
    name = "demo-original"
    chip = lab.chip("temperature-sensor", flash_encryption=False)
    original = await lab.join(name, "temperature-sensor", soc=chip)
    await n.say("attacker", "Reads the complete flash and fuse state and builds an identical twin")
    twin_chip = copy.copy(chip)
    twin_chip.fuses = Fuses(**vars(chip.fuses))
    await original.stop()
    twin = Agent(twin_chip, lab.endpoint, interval=lab.interval)
    started = n.clock()
    lab.agents[name] = twin.start()
    accepted = await twin.wait_for(lambda s: s.state == "trusted")
    await n.check("The twin has every key, so it is accepted at first", accepted, twin.status.state)
    await n.say("device", "The original device reconnects")
    second = Agent(chip, lab.endpoint, interval=lab.interval)
    second.start()
    caught = await _until(lambda: lab.device(name).hold == "identity.clone_suspected")
    elapsed = n.ms(started)
    await n.check("The forked attestation history exposes the copy", caught, lab.device(name).hold)
    await n.check("The shared identity is quarantined", _state(lab, name) == "quarantined", _state(lab, name))
    await second.stop()
    await twin.stop()
    return elapsed


async def debug_port(lab: Lab, n: Narrator) -> float:
    await n.say("attacker", "Swaps in a unit whose JTAG debug port was never locked")
    started = n.clock()
    await lab.join("demo-debug", "camera", soc=lab.chip("camera", debug_disabled=False))
    caught = await _until(lambda: _state(lab, "demo-debug") == "quarantined")
    elapsed = n.ms(started)
    reasons = lab.platform.runtime(lab.device("demo-debug").id).result.reasons
    await n.check("The open debug port is reported", "config.debug_enabled" in reasons, ", ".join(reasons))
    await n.check("The device is quarantined", caught, _state(lab, "demo-debug"))
    return elapsed


# --- misuse of a trusted position ------------------------------------------------------------------


async def lateral_movement(lab: Lab, n: Narrator) -> float:
    await lab.join("demo-lock", "smart-lock")
    lock = lab.agents["demo-lock"]
    lock.locked = True
    agent = await lab.join("demo-insider", "temperature-sensor")
    await n.say("attacker", "Exploits a bug in genuine firmware and controls a fully attested sensor")
    started = n.clock()
    first = await agent.request("demo-lock", "lock.unlock")
    await n.check("The sensor cannot open the door", not first[0] and lock.locked, first[1])
    attempts = 1
    while _state(lab, "demo-insider") != "quarantined" and attempts < 10:
        await agent.request("demo-lock", "lock.unlock")
        attempts += 1
    elapsed = n.ms(started)
    await n.say("gateway", "Every refused attempt costs reputation")
    await n.check(
        "Repeated attempts end in quarantine",
        _state(lab, "demo-insider") == "quarantined",
        f"after {attempts} attempts",
    )
    return elapsed


async def flood(lab: Lab, n: Narrator) -> float:
    agent = await lab.join("demo-flood", "air-quality-sensor")
    await n.say("attacker", "Turns the sensor into a flood source: 200 messages at once")
    started = n.clock()
    answers = await asyncio.gather(
        *(agent.publish("env.air", {"co2_ppm": 500, "pm25": 5.0}) for _ in range(200))
    )
    elapsed = n.ms(started)
    accepted = sum(ok for ok, _ in answers)
    limit = lab.platform.policy.telemetry_burst + 5
    await n.check("The rate limit holds", accepted <= limit, f"{accepted} of 200 accepted")
    code = "telemetry.rate_limited"
    while code == "telemetry.rate_limited":  # wait for the limiter, or this would test it twice
        await asyncio.sleep(0.2)
        ok, code = await agent.publish("env.air", {"co2_ppm": -9999, "pm25": 5.0})
    await n.check(
        "An impossible reading is refused as implausible", not ok and code == "telemetry.implausible", code
    )
    await n.check(
        "The gateway still serves other devices",
        len(lab.gateway.sessions) > 0,
        f"{len(lab.gateway.sessions)} sessions live",
    )
    return elapsed


async def revocation(lab: Lab, n: Narrator) -> float:
    agent = await lab.join("demo-stolen", "smart-lock")
    await n.say("operator", "A trusted lock is reported stolen and gets revoked")
    started = n.clock()
    lab.platform.revoke(lab.device("demo-stolen").id)
    cut = await _until(lambda: lab.device("demo-stolen").id not in lab.gateway.sessions)
    elapsed = n.ms(started)
    await n.check("The live session is cut", cut, f"{elapsed:.1f} ms")
    refused = await agent.wait_for(lambda s: s.error == "identity.revoked")
    await n.check("The device cannot come back", refused, agent.status.error)
    return elapsed


async def vulnerable_release(lab: Lab, n: Narrator) -> float:
    role = "camera"
    agent = await lab.join("demo-cve", role)
    current = lab.current(role)
    major, minor, _ = (int(p) for p in current.info.version.split("."))
    fixed = lab.deployment.build_release(
        PRODUCTS[role].model,
        role,
        f"{major}.{minor + 1}.0",
        current.info.security_counter + 1,
        notes="Security fix",
    )
    await n.say(
        "operator", f"A vulnerability in {current.info.version} becomes public. {fixed.info.version} is ready"
    )
    lab.releases[role][fixed.info.version] = fixed
    lab.platform.publish_release(fixed.manifest, fixed.image)
    mark = _mark(lab)
    started = n.clock()
    lab.platform.withdraw_release(current.info.digest)
    affected = lab.device("demo-cve").id
    limited = await _until(lambda: any(e.device == affected for e in _events(lab, "state.restricted", mark)))
    elapsed = n.ms(started)
    await n.check("Devices on that version lose privileges at once", limited, f"{elapsed:.0f} ms")
    healed = await _until(lambda: _state(lab, "demo-cve") == "trusted")
    await n.check(
        "They update and recover without an operator",
        healed and agent.booted.version == fixed.info.version,
        f"{_state(lab, 'demo-cve')}, {agent.booted.version}",
    )
    return elapsed


async def rogue_gateway(lab: Lab, n: Narrator) -> float:
    await n.say("attacker", "Puts a fake gateway on the network to collect evidence and send commands")
    received = bytearray()

    async def serve(reader, writer):
        received.extend(await reader.read(4096))
        writer.close()

    with tempfile.TemporaryDirectory() as folder:
        fake = Deployment.create(Path(folder) / "fake-network")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(fake.gateway_cert_file, fake.gateway_key_file)
        context.set_alpn_protocols(["trustmesh/1"])
        server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=context)
        port = server.sockets[0].getsockname()[1]
        agent = Agent(lab.chip("smart-lock"), Endpoint("127.0.0.1", port, lab.deployment.mesh_cert_file))
        started = n.clock()
        agent.start()
        refused = await agent.wait_for(lambda s: s.error != "")
        elapsed = n.ms(started)
        await agent.stop()
        server.close()
    await n.check(
        "The device refuses the gateway", refused and "VERIFY" in agent.status.error, agent.status.error
    )
    await n.check("Nothing leaked to the fake gateway", not received, f"{len(received)} bytes received")
    return elapsed


SCENARIOS: dict[str, Scenario] = {
    s.id: s
    for s in (
        Scenario("legitimate", "Genuine device joins", "legitimate", "None. This is the normal case", "Enrollment, attestation and role policy", legitimate),
        Scenario("counterfeit", "Counterfeit device", "unauthorized", "A copy of the product without the maker's key", "Manufacturer certificate checked in TLS", counterfeit),
        Scenario("unregistered", "Genuine but not enrolled", "unauthorized", "A real device bought in a shop", "Enrollment registry", unregistered),
        Scenario("stolen-token", "Reused enrollment token", "unauthorized", "An enrollment token that was already used", "Single-use tokens", stolen_token),
        Scenario("legacy-client", "Plaintext and old TLS", "unauthorized", "Network access", "TLS 1.3 only, client certificate required", legacy_client),
        Scenario("rogue-gateway", "Fake gateway", "unauthorized", "Control of the local network", "Device trusts only the mesh CA", rogue_gateway),
        Scenario("tampered", "Backdoored firmware", "tampered", "Physical access and a secure boot bypass", "DICE measurement against signed releases", tampered),
        Scenario("forged-measurement", "Firmware that lies", "tampered", "An implant that reports the genuine hash", "Hash certified by the boot layer", forged_measurement),
        Scenario("replay", "Replayed evidence", "tampered", "A recording of valid evidence", "Single-use 256-bit nonce", replay),
        Scenario("borrowed-evidence", "Relayed evidence", "tampered", "A healthy device that answers for a sick one", "TLS key and evidence key are the same", borrowed_evidence),
        Scenario("downgrade", "Firmware downgrade", "tampered", "An old, correctly signed release", "Rollback fuse, then minimum security version", downgrade),
        Scenario("clone", "Cloned device", "tampered", "Every secret of a real device", "Continuity chain", clone),
        Scenario("debug-port", "Open debug port", "tampered", "A unit with JTAG enabled", "Certified boot configuration", debug_port),
        Scenario("lateral-movement", "Compromised insider", "misuse", "Code execution inside genuine firmware", "Least privilege and reputation", lateral_movement),
        Scenario("flood", "Flood and false data", "misuse", "A trusted sensor", "Rate limit and plausibility checks", flood),
        Scenario("revocation", "Stolen device", "misuse", "A trusted device in the wrong hands", "Live revocation", revocation),
        Scenario("vulnerable-release", "Vulnerable release", "misuse", "A published exploit for the current firmware", "Withdrawal and automatic recovery", vulnerable_release),
    )
}  # fmt: skip

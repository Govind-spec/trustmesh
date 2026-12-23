"""A live gateway against clients that break the protocol."""

from __future__ import annotations

import asyncio
import random
import ssl

import pytest

from trustmesh import wire
from trustmesh.device.agent import Agent, client_context
from trustmesh.pki import GATEWAY_NAME
from trustmesh.wire import Msg


async def connect(lab, soc=None):
    booted = (soc or lab.chip("camera")).boot()
    streams = await asyncio.open_connection(
        "127.0.0.1",
        lab.gateway.port,
        ssl=client_context(booted, lab.deployment.mesh_cert_file),
        server_hostname=GATEWAY_NAME,
    )
    return booted, *streams


async def refusal(reader) -> str:
    """The code of the gateway's error, or "closed"."""
    try:
        async with asyncio.timeout(5):
            while True:
                kind, body = await wire.read(reader)
                if kind is Msg.ERROR:
                    return body["code"]
    except (OSError, EOFError):
        return "closed"


async def still_works(lab) -> bool:
    agent = await lab.join("witness", "camera")
    return agent.status.state == "trusted"


@pytest.mark.attack
@pytest.mark.parametrize(
    "first",
    [
        b"\xff\xff\xff\xff",
        b"\x00\x00\x00\x02\x01\x01",
        b"GET / HTTP/1.1\r\nHost: gateway\r\n\r\n",
        wire.pack(Msg.TELEMETRY, {"id": 1, "topic": "camera.motion", "data": {"events": 1}}),
        wire.pack(Msg.EVIDENCE, {"evidence": b"x"}),
        wire.pack(Msg.HELLO, {}),
        wire.pack(Msg.HELLO, {"device_cert": "text"}),
        wire.pack(Msg.HELLO, {"device_cert": b"\x30\x03\x02\x01\x01"}),
        wire.pack(Msg.ERROR, {}),
    ],
)
async def test_a_bad_first_message_ends_the_session(lab, first):
    _, reader, writer = await connect(lab)
    writer.write(first)
    assert await refusal(reader) != ""
    writer.close()
    assert lab.platform.store.devices() == []
    assert await still_works(lab)


@pytest.mark.attack
@pytest.mark.parametrize(
    "early",
    [
        (Msg.TELEMETRY, {"id": 1, "topic": "camera.motion", "data": {"events": 1}}),
        (Msg.REQUEST, {"id": 1, "target": "witness", "action": "lock.unlock"}),
        (Msg.FW_PULL, {"offset": 0}),
        (Msg.RESULT_ACK, {}),
    ],
)
async def test_nothing_is_accepted_before_attestation(lab, early):
    booted, reader, writer = await connect(lab)
    token = lab.token("eager", "camera")
    writer.write(wire.pack(Msg.HELLO, {"device_cert": booted.device_cert, "token": token}))
    writer.write(wire.pack(*early))
    assert await refusal(reader) == "decode.malformed"
    writer.close()
    assert lab.device("eager").state == "pending"
    assert lab.device("eager").reputation < 1


@pytest.mark.attack
async def test_a_borrowed_device_certificate_is_not_an_identity(lab):
    """TLS with my own key, but another device's certificate in HELLO."""
    victim = lab.chip("camera").boot()
    _, reader, writer = await connect(lab)
    token = lab.token("thief", "camera")
    writer.write(wire.pack(Msg.HELLO, {"device_cert": victim.device_cert, "token": token}))
    assert await refusal(reader) == "identity.chain"
    writer.close()
    assert lab.device("thief") is None


@pytest.mark.attack
async def test_silent_device_is_noticed(tmp_path):
    from trustmesh.sim.lab import Lab

    lab = await Lab.start(challenge_lifetime=0.3)
    try:
        booted, reader, writer = await connect(lab)
        hello = {"device_cert": booted.device_cert, "token": lab.token("mute", "camera")}
        writer.write(wire.pack(Msg.HELLO, hello))
        assert await refusal(reader) != ""
        assert "attestation.timeout" in {e.kind for e in lab.platform.store.recent_audit()}
        writer.close()
    finally:
        await lab.stop()


@pytest.mark.attack
async def test_random_bytes_after_attestation_do_not_hurt_the_gateway(lab):
    rng = random.Random(1)
    for _ in range(12):
        agent = await lab.join("fuzzer", "camera")
        payload = rng.randbytes(rng.randrange(1, 400))
        agent._writer.write(len(payload).to_bytes(4, "big") + payload)
        await agent.wait_for(lambda s: not s.connected, 5)
    assert await still_works(lab)


@pytest.mark.attack
async def test_connections_without_a_handshake_are_bounded():
    from trustmesh.sim.lab import Lab

    lab = await Lab.start(pending_connections=8, handshake_timeout=0.5)
    try:
        held = [await asyncio.open_connection("127.0.0.1", lab.gateway.port) for _ in range(30)]
        await asyncio.sleep(0.2)
        assert lab.gateway._pending <= 8
        assert lab.platform.counters["connection.rejected"] >= 20
        await asyncio.sleep(0.6)  # idle handshakes time out and the gateway is free again
        assert lab.gateway.last_rejection == "TLS handshake took too long"
        assert await still_works(lab)
        for _, writer in held:
            writer.close()
    finally:
        await lab.stop()


@pytest.mark.attack
async def test_sessions_cannot_be_resumed(lab):
    """Every connection must prove possession of the Alias key again."""
    booted = lab.chip("camera").boot()
    context = client_context(booted, lab.deployment.mesh_cert_file)
    reader, writer = await asyncio.open_connection(
        "127.0.0.1", lab.gateway.port, ssl=context, server_hostname=GATEWAY_NAME
    )
    tls: ssl.SSLObject = writer.get_extra_info("ssl_object")
    assert tls.version() == "TLSv1.3"
    writer.write(wire.pack(Msg.HELLO, {"device_cert": booted.device_cert}))
    await refusal(reader)
    assert not tls.session_reused
    assert tls.session is None or not tls.session.has_ticket
    writer.close()


async def test_a_second_connection_replaces_the_first(lab):
    chip = lab.chip("camera")
    first = await lab.join("lobby", "camera", soc=chip)
    second = Agent(chip, lab.endpoint, interval=0.2).start()
    await second.wait_for(lambda s: s.state == "trusted")
    assert second.status.state == "trusted"
    assert len([s for s in lab.gateway.sessions if s == lab.device("lobby").id]) == 1
    await first.stop()
    await second.stop()


async def test_updates_install_and_burn_the_rollback_fuse(lab):
    chip = lab.chip("camera", "1.0.0")
    agent = await lab.join("old", "camera", soc=chip)
    await agent.wait_for(lambda s: s.state == "trusted", 10)
    assert agent.status.state == "trusted"
    assert agent.booted.version == "1.1.0"
    assert chip.fuses.rollback_counter == 2


async def test_state_survives_a_gateway_restart(tmp_path):
    from trustmesh.policy import Policy
    from trustmesh.sim.lab import Lab, open_platform

    lab = await Lab.start(root=tmp_path / "net")
    agent = await lab.join("lobby", "camera")
    head = agent.soc.continuity
    await asyncio.sleep(0.1)
    await lab.stop()
    platform = open_platform(lab.deployment, Policy.load())
    device = platform.store.devices()[0]
    assert (device.name, device.state, device.continuity) == ("lobby", "trusted", head)
    platform.store.close()


async def test_a_device_can_be_stopped_at_any_moment(lab):
    """Regression: a stop() during the socket's closing handshake was lost and the agent ran for ever."""
    chip = lab.chip("camera")
    agent = await lab.join("lobby", "camera", soc=chip)
    for step in range(40):
        lab.gateway.sessions[lab.device("lobby").id].close("test", "closed by the test")
        for _ in range(step % 14):
            await asyncio.sleep(0)
        async with asyncio.timeout(5):
            await agent.stop()
        agent = Agent(chip, lab.endpoint, interval=0.2).start()
        assert await agent.wait_for(lambda s: s.state == "trusted")
    await agent.stop()

"""Dashboard API: login, cross-site protection and what an operator can do."""

from __future__ import annotations

import asyncio
import json
import time

import aiohttp
import pytest
import pytest_asyncio

from trustmesh.gateway.api import COOKIE, Dashboard
from trustmesh.gateway.operator import OperatorAuth, create_operator
from trustmesh.sim.control import ScenarioRunner


@pytest_asyncio.fixture
async def site(lab):
    token = create_operator(lab.deployment.operator_file)
    dashboard = Dashboard(lab.platform, OperatorAuth(lab.deployment.operator_file), port=0)
    await dashboard.start()
    jar = aiohttp.CookieJar(unsafe=True)
    async with aiohttp.ClientSession(dashboard.url, cookie_jar=jar) as client:
        client.token, client.lab, client.dashboard = token, lab, dashboard
        yield client
    await dashboard.stop()


async def login(site) -> None:
    async with site.post("/api/login", json={"token": site.token}) as response:
        assert response.status == 200


async def post(site, path: str, body: dict | None = None, **options) -> tuple[int, dict]:
    async with site.post(path, json=body or {}, **options) as response:
        return response.status, await response.json()


async def test_login_sets_a_protected_cookie(site):
    async with site.post("/api/login", json={"token": site.token}) as response:
        cookie = response.headers["Set-Cookie"]
    assert "HttpOnly" in cookie
    assert "SameSite=Strict" in cookie
    async with site.get("/api/state") as response:
        assert response.status == 200
        state = await response.json()
        assert {"devices", "releases", "audit", "stats"} <= set(state)
        assert state["login"] is True


@pytest.mark.attack
@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/api/state"),
        ("GET", "/api/events"),
        ("GET", "/api/devices/x/audit"),
        ("POST", "/api/devices/x/revoke"),
        ("POST", "/api/enrollments"),
        ("POST", "/api/releases/00/withdraw"),
        ("POST", "/api/lab/run"),
    ],
)
async def test_everything_needs_a_login(site, method, path):
    async with site.request(method, path, json={} if method == "POST" else None) as response:
        assert response.status == 401
    site.cookie_jar.update_cookies({COOKIE: "guessed"}, response.url)
    async with site.request(method, path, json={} if method == "POST" else None) as response:
        assert response.status == 401


@pytest.mark.attack
async def test_parallel_guessing_is_limited(site):
    answers = await asyncio.gather(*(post(site, "/api/login", {"token": f"guess-{i}"}) for i in range(20)))
    assert {status for status, _ in answers} == {401}
    status, _ = await post(site, "/api/login", {"token": site.token})  # locked for a minute, even if right
    assert status == 401


def test_a_correct_login_does_not_count_as_a_failure(tmp_path):
    token = create_operator(tmp_path / "operator.json")
    auth = OperatorAuth(tmp_path / "operator.json")
    assert all(auth.login(token) for _ in range(8))
    assert token not in (tmp_path / "operator.json").read_text()


@pytest.mark.attack
async def test_cross_site_requests_and_dns_rebinding_are_refused(site):
    await login(site)
    status, _ = await post(site, "/api/enrollments", headers={"Origin": "https://evil.example"})
    assert status == 403
    async with site.post("/api/enrollments", data={"name": "x", "role": "camera"}) as response:  # HTML form
        assert response.status == 415
    async with site.get("/api/state", headers={"Host": "evil.example"}) as response:
        assert response.status == 421


@pytest.mark.attack
@pytest.mark.parametrize(
    "options",
    [{}, {"host": "0.0.0.0"}, {"host": "0.0.0.0", "lab": object()}, {"host": "::", "lab": object()}],
)
def test_only_a_local_lab_may_run_without_a_login(options):
    with pytest.raises(ValueError, match="without a login"):
        Dashboard(None, None, **options)


@pytest_asyncio.fixture
async def open_site(lab):
    dashboard = Dashboard(lab.platform, None, port=0, lab=ScenarioRunner(lab, pace=0))
    await dashboard.start()
    async with aiohttp.ClientSession(dashboard.url) as client:
        client.lab = lab
        yield client
    await dashboard.stop()


async def test_the_lab_opens_without_a_login(open_site):
    async with open_site.get("/api/state") as response:
        assert response.status == 200
        assert (await response.json())["login"] is False
    async with open_site.get("/api/events") as stream:
        assert (await stream.content.readline()).strip() == b"event: snapshot"
    status, _ = await post(open_site, "/api/enrollments", {"name": "new-camera", "role": "camera"})
    assert status == 200
    status, _ = await post(open_site, "/api/login", {"token": "anything"})
    assert status == 404


@pytest.mark.attack
async def test_other_websites_cannot_use_the_open_lab(open_site):
    """Without a login, these checks are all that stands between a web page and the lab."""
    body = {"scenario": "counterfeit"}
    for origin in ("https://evil.example", "http://localhost:1", "null"):
        status, _ = await post(open_site, "/api/lab/run", body, headers={"Origin": origin})
        assert status == 403
    async with open_site.post("/api/lab/run", data=json.dumps(body)) as response:  # no preflight needed
        assert response.status == 415
    for method, path in (("GET", "/api/state"), ("GET", "/api/events"), ("POST", "/api/lab/run")):
        options = {"json": body} if method == "POST" else {}
        async with open_site.request(method, path, headers={"Host": "evil.example"}, **options) as response:
            assert response.status == 421
    async with open_site.get("/api/state", headers={"Origin": "https://evil.example"}) as response:
        assert "Access-Control-Allow-Origin" not in response.headers  # the browser hides the answer


async def test_page_has_a_strict_content_security_policy(site):
    async with site.get("/") as response:
        policy = response.headers["Content-Security-Policy"]
        page = await response.text()
    assert "default-src 'none'" in policy
    assert "unsafe-inline" not in policy
    assert "<script>" not in page
    assert " style=" not in page
    async with site.get("/../../pyproject.toml") as response:
        assert response.status == 404


@pytest.mark.parametrize("body", [b"", b"[]", b"{}", b'{"name": 1, "role": "camera"}', b"{" * 5000])
async def test_malformed_bodies_get_a_clean_error(site, body):
    await login(site)
    headers = {"Content-Type": "application/json"}
    async with site.post("/api/enrollments", data=body, headers=headers) as response:
        assert response.status == 400
        assert "Traceback" not in await response.text()


@pytest.mark.attack
@pytest.mark.parametrize("name", ["<img src=x>", "a", "UPPER", "a" * 40, "x'; DROP TABLE devices;--"])
async def test_device_names_are_restricted(site, name):
    await login(site)
    status, answer = await post(site, "/api/enrollments", {"name": name, "role": "camera"})
    assert (status, answer["code"]) == (409, "enrollment.bad_name")


async def test_enroll_revoke_and_live_stream(site):
    await login(site)
    status, answer = await post(site, "/api/enrollments", {"name": "new-camera", "role": "camera"})
    assert status == 200
    assert len(answer["token"]) >= 32
    agent = await site.lab.join("lobby", "camera")
    assert agent.status.state == "trusted"
    device = site.lab.device("lobby")

    async with site.get("/api/events") as stream:
        assert (await stream.content.readline()).strip() == b"event: snapshot"
        snapshot = json.loads((await stream.content.readline())[len(b"data: ") :])
        assert [d["name"] for d in snapshot["devices"]] == ["lobby"]
        started = time.perf_counter()
        status, _ = await post(site, f"/api/devices/{device.id}/revoke")
        assert status == 200
        async with asyncio.timeout(2):
            while b'"state":"revoked"' not in await stream.content.readline():
                pass
        assert time.perf_counter() - started < 1
    await agent.wait_for(lambda s: s.error == "identity.revoked")
    assert agent.status.error == "identity.revoked"
    status, answer = await post(site, f"/api/devices/{device.id}/reenroll")
    assert answer["code"] == "identity.revoked"  # revocation is permanent


async def test_closing_a_browser_tab_is_not_an_error(site, caplog):
    await login(site)
    hub = site.lab.platform.hub
    for _ in range(5):
        async with site.get("/api/events") as stream:
            await stream.content.readline()
            stream.close()
        for number in range(20):  # the gateway writes to a connection that is gone
            hub.publish("scenario", {"number": number})
            await asyncio.sleep(0)
    async with asyncio.timeout(5):
        while hub._queues:  # and forgets the subscriber
            hub.publish("scenario", {})
            await asyncio.sleep(0.01)
    assert not [r for r in caplog.records if r.name == "aiohttp.server"]


async def test_logout_ends_the_session(site):
    await login(site)
    assert (await post(site, "/api/logout"))[0] == 200
    async with site.get("/api/state") as response:
        assert response.status == 401

"""Dashboard: a small JSON API, a live event stream and static files."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import ssl
from collections.abc import Awaitable, Callable
from importlib import resources
from typing import Protocol

from aiohttp import web

from ..errors import SecurityError
from .operator import OperatorAuth
from .platform import Platform

log = logging.getLogger("trustmesh.dashboard")
COOKIE = "trustmesh_session"
LOCAL_HOSTS = ("127.0.0.1", "localhost")

_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cache-Control": "no-store",
}
_STATIC = {
    "": ("index.html", "text/html"),
    "app.js": ("app.js", "text/javascript"),
    "style.css": ("style.css", "text/css"),
}


class LabControl(Protocol):
    """Implemented by the attack lab. A production gateway is started without one."""

    def describe(self) -> dict: ...
    def run(self, scenario_id: str) -> None: ...


class Dashboard:
    def __init__(
        self,
        platform: Platform,
        auth: OperatorAuth | None,
        *,
        host: str = "127.0.0.1",
        port: int = 8080,
        tls: ssl.SSLContext | None = None,
        lab: LabControl | None = None,
    ):
        if auth is None and (lab is None or host not in LOCAL_HOSTS):
            raise ValueError("only the lab, on this computer, may run without a login")
        self.platform, self.auth, self.lab = platform, auth, lab
        self.host, self.port, self._tls = host, port, tls
        self._runner: web.AppRunner | None = None
        app = web.Application(middlewares=[self._guard], client_max_size=16 << 10)
        app.add_routes(
            [
                web.get("/api/state", self._state),
                web.get("/api/events", self._events),
                web.get("/api/devices/{id}/audit", self._device_audit),
                web.post("/api/devices/{id}/{action}", self._device_action),
                web.post("/api/enrollments", self._enroll),
                web.post("/api/releases/{fwid}/withdraw", self._withdraw),
                web.post("/api/lab/run", self._lab_run),
                web.get("/{name:|app\\.js|style\\.css}", self._static),
            ]
        )
        if auth is not None:
            app.add_routes([web.post("/api/login", self._login), web.post("/api/logout", self._logout)])
        self.app = app

    async def start(self) -> None:
        self._runner = web.AppRunner(self.app, access_log=None, shutdown_timeout=1)
        await self._runner.setup()
        site = web.TCPSite(self._runner, self.host, self.port, ssl_context=self._tls)
        await site.start()
        self.port = site._server.sockets[0].getsockname()[1]
        log.info("dashboard: %s", self.url)

    async def stop(self) -> None:
        if self._runner:
            await self._runner.cleanup()

    @property
    def url(self) -> str:
        return f"{'https' if self._tls else 'http'}://{self.host}:{self.port}/"

    # --- request guard -----------------------------------------------------------------------

    @web.middleware
    async def _guard(self, request: web.Request, handler: Callable[..., Awaitable]) -> web.StreamResponse:
        """Checks that every request passes: right host, right origin, logged in."""
        try:
            allowed = {f"{name}:{self.port}" for name in (self.host, "localhost", "127.0.0.1")}
            if request.host not in allowed:  # stops DNS rebinding
                raise web.HTTPMisdirectedRequest(text="Unknown host")
            if request.method != "GET":
                origin = request.headers.get("Origin")
                if origin is not None and origin.partition("://")[2] != request.host:
                    raise web.HTTPForbidden(text="Cross-origin request")
                if request.content_type != "application/json":  # a plain HTML form cannot send this
                    raise web.HTTPUnsupportedMediaType(text="Send application/json")
            public = request.path == "/api/login" or not request.path.startswith("/api/")
            if not public and not self._logged_in(request):
                raise web.HTTPUnauthorized(text="Log in first")
            response = await handler(request)
        except SecurityError as exc:
            response = web.json_response({"code": exc.code, "message": str(exc)}, status=409)
        except web.HTTPException as exc:
            response = web.json_response(
                {"code": f"http.{exc.status}", "message": exc.text}, status=exc.status
            )
        if not response.prepared:
            response.headers.update(_HEADERS)
        return response

    def _logged_in(self, request: web.Request) -> bool:
        return self.auth is None or self.auth.valid(request.cookies.get(COOKIE))

    async def _body(self, request: web.Request, *fields: str) -> list[str]:
        try:
            body = await request.json()
            values = [body[f] for f in fields]
        except (ValueError, KeyError, TypeError) as exc:
            raise web.HTTPBadRequest(text=f"Expected JSON with {', '.join(fields)}") from exc
        if not all(isinstance(v, str) and len(v) <= 256 for v in values):
            raise web.HTTPBadRequest(text="Fields must be short strings")
        return values

    # --- handlers ----------------------------------------------------------------------------

    async def _static(self, request: web.Request) -> web.Response:
        name, kind = _STATIC[request.match_info["name"]]
        body = resources.files("trustmesh.gateway").joinpath("web", name).read_bytes()
        return web.Response(body=body, content_type=kind, charset="utf-8")

    async def _login(self, request: web.Request) -> web.Response:
        (token,) = await self._body(request, "token")
        session = await asyncio.to_thread(self.auth.login, token)  # scrypt is slow on purpose
        if session is None:
            self.platform.log("operator.login_failed", "warning", None, peer=request.remote)
            raise web.HTTPUnauthorized(text="Wrong token, or too many attempts. Wait a minute.")
        self.platform.log("operator.login", "info", None, peer=request.remote)
        response = web.json_response({"ok": True})
        response.set_cookie(
            COOKIE, session, httponly=True, samesite="Strict", secure=self._tls is not None, path="/api"
        )
        return response

    async def _logout(self, request: web.Request) -> web.Response:
        self.auth.logout(request.cookies.get(COOKIE))
        response = web.json_response({"ok": True})
        response.del_cookie(COOKIE, path="/api")
        return response

    def _snapshot(self) -> dict:
        p = self.platform
        return {
            "now": p.clock(),
            "devices": [p.view(d) for d in p.store.devices()],
            "releases": p.release_views(),
            "audit": [p.name_entry(e.to_dict()) for e in p.store.recent_audit(200)],
            "stats": p.stats(),
            "roles": sorted(p.policy.roles),
            "policy": {
                "trusted_at": p.policy.trusted_at,
                "restricted_at": p.policy.restricted_at,
                "result_lifetime": p.policy.result_lifetime,
            },
            "lab": self.lab.describe() if self.lab else None,
            "login": self.auth is not None,
        }

    async def _state(self, _: web.Request) -> web.Response:
        return web.json_response(self._snapshot())

    async def _events(self, request: web.Request) -> web.StreamResponse:
        """Server-sent events. The first message is a full snapshot, so there is no gap to miss."""
        response = web.StreamResponse(headers={"Content-Type": "text/event-stream", **_HEADERS})
        with self.platform.hub.subscribe() as queue, contextlib.suppress(ConnectionResetError):
            await response.prepare(request)
            await self._send(response, "snapshot", self._snapshot())
            while self._logged_in(request):  # logging out also ends the stream
                try:
                    kind, data = await asyncio.wait_for(queue.get(), 15)
                except TimeoutError:
                    await response.write(b": keep-alive\n\n")
                    continue
                await self._send(response, kind, self._snapshot() if kind == "resync" else data)
        return response

    @staticmethod
    async def _send(response: web.StreamResponse, kind: str, data: object) -> None:
        text = json.dumps(data, separators=(",", ":"))
        await response.write(f"event: {kind}\ndata: {text}\n\n".encode())

    async def _device_audit(self, request: web.Request) -> web.Response:
        entries = self.platform.store.recent_audit(40, request.match_info["id"])
        return web.json_response([self.platform.name_entry(e.to_dict()) for e in entries])

    async def _device_action(self, request: web.Request) -> web.Response:
        p, device_id = self.platform, request.match_info["id"]
        actions: dict[str, Callable[[str], object]] = {
            "quarantine": p.quarantine,
            "release": p.release_hold,
            "revoke": p.revoke,
            "remove": p.remove,
            "reattest": p.reattest,
            "update": p.offer_update,
            "reenroll": p.issue_reenrollment_token,
        }
        action = actions.get(request.match_info["action"])
        if action is None:
            raise web.HTTPNotFound(text="Unknown action")
        result = action(device_id)
        return web.json_response({"ok": True, "result": result})

    async def _enroll(self, request: web.Request) -> web.Response:
        name, role = await self._body(request, "name", "role")
        token = self.platform.issue_token(name, role)
        lifetime = self.platform.policy.enrollment_token_lifetime
        return web.json_response({"token": token, "expires_in": lifetime})

    async def _withdraw(self, request: web.Request) -> web.Response:
        try:
            fwid = bytes.fromhex(request.match_info["fwid"])
        except ValueError as exc:
            raise web.HTTPBadRequest(text="Bad firmware id") from exc
        self.platform.withdraw_release(fwid)
        return web.json_response({"ok": True})

    async def _lab_run(self, request: web.Request) -> web.Response:
        if self.lab is None:
            raise web.HTTPNotFound(text="The attack lab is not enabled on this gateway")
        (scenario,) = await self._body(request, "scenario")
        self.lab.run(scenario)
        return web.json_response({"ok": True})

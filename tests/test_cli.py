"""Every role as its own process, the way the setup guide describes it."""

from __future__ import annotations

import json
import os
import re
import signal
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request

import pytest

from trustmesh.cli import main


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Process:
    """A command in the background whose output can be waited for."""

    def __init__(self, log, *arguments, **environment):
        self.log = log
        self._process = subprocess.Popen(
            [sys.executable, "-u", "-m", "trustmesh.cli", *map(str, arguments)],
            stdout=log.open("w"),
            stderr=subprocess.STDOUT,
            env={**os.environ, **environment},
        )

    def wait_for(self, pattern: str, seconds: float = 20) -> re.Match:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if found := re.search(pattern, self.log.read_text()):
                return found
            time.sleep(0.05)
        raise AssertionError(f"{pattern!r} not in:\n{self.log.read_text()}")

    def stop(self) -> int:
        self._process.send_signal(signal.SIGINT)
        return self.exit_code()

    def exit_code(self) -> int:
        try:
            return self._process.wait(15)
        except subprocess.TimeoutExpired:
            self._process.kill()
            raise


def test_gateway_and_device_as_separate_processes(tmp_path, capsys, monkeypatch):
    var, port, web = tmp_path / "var", free_port(), free_port()
    assert main(["init", "--dir", str(var)]) == 0
    operator = re.search(r"[A-Za-z0-9_-]{32}", capsys.readouterr().out)[0]
    assert main(["init", "--dir", str(var)]) == 1  # never overwrites keys
    assert main(["release", "TM-ENV-1", "1.0.0", "1", "--dir", str(var)]) == 0
    assert main(["release", "TM-ENV-1", "not-a-version", "1", "--dir", str(var)]) == 1

    gateway = Process(
        tmp_path / "gateway.log", "gateway", "--dir", var, "--port", port, "--dashboard-port", web
    )
    device = None
    try:
        gateway.wait_for("Dashboard")
        with pytest.raises(urllib.error.HTTPError, match="401"):  # unlike the lab, a gateway needs a login
            urllib.request.urlopen(f"http://127.0.0.1:{web}/api/state", timeout=10)
        capsys.readouterr()
        monkeypatch.setenv("TRUSTMESH_OPERATOR_TOKEN", "wrong")
        enroll = ["enroll", "lobby", "temperature-sensor", "--url", f"http://127.0.0.1:{web}"]
        assert main(enroll) == 1
        monkeypatch.setenv("TRUSTMESH_OPERATOR_TOKEN", operator)
        assert main(enroll) == 0
        token = capsys.readouterr().out.strip()

        run = ("device", "lobby", "temperature-sensor", "--dir", var, "--port", port)
        stranger = Process(tmp_path / "stranger.log", "device", "stranger", "temperature-sensor", *run[3:])
        assert stranger.exit_code() == 1  # ends by itself: asking again would not help
        assert "enrollment.unregistered" in stranger.log.read_text()
        device = Process(tmp_path / "device.log", *run, "--token", token)
        device.wait_for("lobby: trusted")
        assert device.stop() == 0
        device = Process(tmp_path / "device2.log", *run)  # same identity after a restart, without a token
        device.wait_for("lobby: trusted")
    finally:
        if device:
            device.stop()
        assert gateway.stop() == 0

    assert main(["audit", "--dir", str(var)]) == 0
    with sqlite3.connect(var / "gateway" / "state.db") as db:
        db.execute("UPDATE audit SET detail = '{}' WHERE seq = 2")
    assert main(["audit", "--dir", str(var)]) != 0


def test_lab_runs_a_scenario_from_the_dashboard(tmp_path):
    web = free_port()
    lab = Process(tmp_path / "lab.log", "lab", "--port", free_port(), "--dashboard-port", web, "--pace", 0)
    try:
        url = f"http://127.0.0.1:{web}"
        lab.wait_for(re.escape(url))
        assert "token" not in lab.log.read_text()  # the lab has no login

        def call(path: str, body: dict | None = None):
            request = urllib.request.Request(
                url + path,
                data=None if body is None else json.dumps(body).encode(),
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(request, timeout=10) as response:
                return json.load(response)

        call("/api/lab/run", {"scenario": "counterfeit"})
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            state = call("/api/state")
            if any(e["kind"] == "tls.rejected" for e in state["audit"]):
                break
            time.sleep(0.1)
        else:
            pytest.fail("the scenario did not run")
        assert len([d for d in state["devices"] if d["state"] == "trusted"]) == 8
    finally:
        assert lab.stop() == 0


def test_demo_reports_in_the_terminal(capsys):
    assert main(["demo", "legitimate", "tampered"]) == 0
    assert "2 of 2" in capsys.readouterr().out
    assert main(["demo", "no-such-scenario"]) != 0

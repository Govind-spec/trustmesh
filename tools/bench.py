#!/usr/bin/env python3
"""Measure TrustMesh and write docs/results.md and docs/results.json.

    python tools/bench.py            about one minute
    python tools/bench.py --trials 5 quick look

Everything runs on one machine over loopback, with Python devices. The numbers describe this software,
not a network or a microcontroller.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import statistics
import subprocess
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import cryptography

from trustmesh import __version__, keys
from trustmesh.sim.lab import Lab
from trustmesh.sim.scenarios import SCENARIOS
from trustmesh.verifier import Challenge, Known, appraise

ROOT = Path(__file__).parent.parent


def summary(samples_ms: list[float]) -> dict:
    cuts = statistics.quantiles(samples_ms, n=100, method="inclusive")
    return {"n": len(samples_ms), "p50": cuts[49], "p95": cuts[94], "max": max(samples_ms)}


def timed(function, count: int) -> list[float]:
    samples = []
    for _ in range(count):
        started = time.perf_counter()
        function()
        samples.append((time.perf_counter() - started) * 1000)
    return samples


# --- single operations --------------------------------------------------------------------------


async def operations() -> dict:
    lab = await Lab.start(interval=3600)
    try:
        chip = lab.chip("camera")
        agent = await lab.join("probe", "camera", soc=chip)
        identity = lab.platform.runtime(lab.device("probe").id).identity
        catalogue = lab.platform.catalogue(identity.model)
        challenge = Challenge(b"n" * 32, b"s" * 16, agent.certificate_seen, 0.0, 10)
        message = agent.make_evidence(challenge.nonce, challenge.session)
        known = Known(identity.id, (chip.continuity,), 0)

        def judge():
            return appraise(
                message,
                identity=identity,
                challenge=challenge,
                known=known,
                catalogue=catalogue,
                now=1.0,
                result_lifetime=60,
            )

        assert not judge().reasons
        verifier_key = keys.generate()
        result = judge().result
        table = {
            "Device: boot (check image, DICE, issue Alias certificate)": summary(timed(chip.boot, 300)),
            "Device: build and sign evidence": summary(
                timed(lambda: agent.make_evidence(challenge.nonce, challenge.session), 500)
            ),
            "Verifier: appraise evidence": summary(timed(judge, 1000)),
            "Verifier: sign the attestation result": summary(timed(lambda: result.sign(verifier_key), 500)),
        }
        joins = []
        for i in range(60):
            fresh = lab.chip("camera")
            started = time.perf_counter()
            await lab.join(f"joiner-{i}", "camera", soc=fresh)
            joins.append((time.perf_counter() - started) * 1000)
        table["Boot, TLS 1.3, enrollment, attestation and verdict together"] = summary(joins)
        return {
            "table": table,
            "evidence_bytes": len(message),
            "result_bytes": len(result.sign(verifier_key)),
        }
    finally:
        await lab.stop()


# --- many devices -------------------------------------------------------------------------------


async def fleet(size: int) -> dict:
    """``size`` genuine devices join at once, attest twice more, then report as fast as they may."""
    lab = await Lab.start(interval=3600, pending_connections=size + 8)
    try:
        chips = [lab.chip("camera") for _ in range(size)]
        started = time.perf_counter()
        agents = await asyncio.gather(
            *(lab.join(f"dev-{i}", "camera", soc=chip, wait=False) for i, chip in enumerate(chips))
        )
        resets = 0

        async def trusted(agent) -> None:
            nonlocal resets
            await agent.wait_for(lambda s: s.state or s.error, 30)
            resets += agent.status.error != ""  # more connections than the system's accept queue holds
            assert await agent.wait_for(lambda s: s.state == "trusted", 30)

        await asyncio.gather(*(trusted(a) for a in agents))
        joined = time.perf_counter() - started
        for expected in (2, 3):
            for device in lab.platform.store.devices():
                lab.platform.reattest(device.id)
            done = await asyncio.gather(
                *(a.wait_for(lambda s, n=expected: s.attestations >= n, 30) for a in agents)
            )
            assert all(done)
        attestations = sum(a.status.attestations for a in agents)
        wrong = sum(a.status.state != "trusted" for a in agents) + sum(
            lab.platform.counters[f"attestation.{tier}"] for tier in ("warning", "contraindicated")
        )
        started = time.perf_counter()
        answers = await asyncio.gather(
            *(a.publish("camera.motion", {"events": 1}) for a in agents for _ in range(10))
        )
        reported = time.perf_counter() - started
        return {
            "devices": size,
            "join_seconds": joined,
            "joins_per_second": size / joined,
            "retried": resets,
            "attestations": attestations,
            "false_alarms": wrong,
            "messages_per_second": len(answers) / reported,
            "messages_refused": sum(not ok for ok, _ in answers),
        }
    finally:
        await lab.stop()


# --- detection ----------------------------------------------------------------------------------


async def _trials(scenario_id: str, count: int) -> list[tuple[bool, float | None]]:
    lab = await Lab.start(interval=0.2)
    try:
        reports = [await SCENARIOS[scenario_id].run(lab) for _ in range(count)]
        return [(r.passed, r.detection_ms) for r in reports]
    finally:
        await lab.stop()


def trials(job: tuple[str, int]) -> list[tuple[bool, float | None]]:
    return asyncio.run(_trials(*job))


def detection(count: int, workers: int) -> dict:
    with ProcessPoolExecutor(workers) as pool:
        outcomes = pool.map(trials, [(name, count) for name in SCENARIOS])
        table = {}
        for (name, scenario), runs in zip(SCENARIOS.items(), outcomes, strict=True):
            times = [ms for _, ms in runs if ms is not None]
            table[name] = {
                "title": scenario.title,
                "defence": scenario.defence,
                "group": scenario.group,
                "trials": count,
                "stopped": sum(passed for passed, _ in runs),
                "p50": statistics.median(times) if times else None,
                "max": max(times) if times else None,
            }
        return table


# --- report -------------------------------------------------------------------------------------


def machine() -> dict:
    chip = platform.processor() or platform.machine()
    if platform.system() == "Darwin":
        chip = subprocess.run(
            ["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True
        ).stdout.strip()
    return {
        "cpu": f"{chip}, {os.cpu_count()} cores",
        "system": f"{platform.system()} {platform.release()}",
        "python": platform.python_version(),
        "cryptography": cryptography.__version__,
        "trustmesh": __version__,
        "date": time.strftime("%Y-%m-%d"),
        "load": round(os.getloadavg()[0], 1),
    }


def render(r: dict) -> str:
    m, attacks = r["machine"], {k: v for k, v in r["detection"].items() if v["group"] != "legitimate"}
    stopped, total = sum(v["stopped"] for v in attacks.values()), sum(v["trials"] for v in attacks.values())
    genuine = sum(f["attestations"] for f in r["fleet"])
    alarms = sum(f["false_alarms"] for f in r["fleet"])
    lines = [
        "# Measured results",
        "",
        "Written by `python tools/bench.py`. Raw numbers: [results.json](results.json).",
        "",
        f"{m['cpu']} · {m['system']} · Python {m['python']} · cryptography {m['cryptography']} · {m['date']} · "
        f"load average {m['load']} at the start",
        "",
        "Gateway and devices ran on one machine over loopback, and the devices were the Python simulator. "
        "These numbers describe this software. They say nothing about a radio network or about the speed of "
        "an ESP32.",
        "",
        "## Detection",
        "",
        f"**{stopped} of {total} attack runs were stopped.** {alarms} false alarms in {genuine} attestations of "
        "genuine devices.",
        "",
        "These are the attacks that the project was designed against, so a full score shows that the defences "
        "work as designed. It is not a detection rate for unknown attacks. "
        "`tests/test_ablation.py` removes the defences one at a time and checks that the attack then succeeds.",
        "",
        "The time runs from the attacker's move to the refusal or state change, as each scenario defines it.",
        "",
        "| Attack | Stopped by | Runs stopped | Median | Slowest |",
        "|---|---|---:|---:|---:|",
    ]
    for v in attacks.values():
        time_cells = "– | –" if v["p50"] is None else f"{v['p50']:.1f} ms | {v['max']:.1f} ms"
        lines.append(f"| {v['title']} | {v['defence']} | {v['stopped']}/{v['trials']} | {time_cells} |")
    lines += [
        "",
        "## Cost of one attestation",
        "",
        "| Operation | Median | 95th percentile | Samples |",
        "|---|---:|---:|---:|",
        *(
            f"| {k} | {v['p50']:.2f} ms | {v['p95']:.2f} ms | {v['n']} |"
            for k, v in r["operations"]["table"].items()
        ),
        "",
        f"Signed evidence is {r['operations']['evidence_bytes']} bytes. The signed attestation result is "
        f"{r['operations']['result_bytes']} bytes.",
        "",
        "## Many devices at once",
        "",
        "All devices boot, connect, enroll and attest at the same moment, then attest twice more and send ten "
        "messages each. Devices and gateway share one Python process and one core, so the gateway alone would "
        "be faster. **Retried** counts devices whose first connection the operating system reset, because its "
        "accept queue was full (128 entries on macOS). They connected again by themselves.",
        "",
        "| Devices | All trusted after | Joins per second | Retried | Attestations | False alarms | Messages per second |",
        "|---:|---:|---:|---:|---:|---:|---:|",
        *(
            f"| {f['devices']} | {f['join_seconds']:.2f} s | {f['joins_per_second']:.0f} | {f['retried']} | {f['attestations']} | "
            f"{f['false_alarms']} | {f['messages_per_second']:.0f} |"
            for f in r["fleet"]
        ),
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--trials", type=int, default=20, help="runs of every scenario")
    parser.add_argument("--workers", type=int, default=4, help="processes for the detection trials")
    parser.add_argument("--out", type=Path, default=ROOT / "docs")
    args = parser.parse_args()
    report = {"machine": machine()}
    print("Single operations", flush=True)
    report["operations"] = asyncio.run(operations())
    print("Fleets", flush=True)
    report["fleet"] = [asyncio.run(fleet(n)) for n in (10, 50, 200)]
    print(f"Detection: {len(SCENARIOS)} scenarios x {args.trials}", flush=True)
    report["detection"] = detection(args.trials, args.workers)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    (args.out / "results.md").write_text(render(report))
    print(f"Wrote {args.out / 'results.md'}")
    return int(any(v["stopped"] != v["trials"] for v in report["detection"].values()))


if __name__ == "__main__":
    raise SystemExit(main())

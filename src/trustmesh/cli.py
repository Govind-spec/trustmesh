"""Command line: ``trustmesh lab`` for everything at once, or each role as its own process."""

from __future__ import annotations

import argparse
import asyncio
import base64
import getpass
import logging
import os
import signal
import ssl
import sys
from pathlib import Path

from . import __version__, keys, release
from .device.agent import Agent, Endpoint
from .device.soc import SimulatedSoC
from .errors import SecurityError
from .firmware import parse_version
from .gateway.api import Dashboard
from .gateway.operator import OperatorAuth, create_operator
from .pki import Assurance
from .policy import Policy
from .provision import Deployment
from .sim.lab import FLEET, PRODUCTS, Lab, open_gateway, open_platform
from .store import Store

DEFAULT_DIR = Path("var")


async def _until_stopped() -> None:
    stop, loop = asyncio.Event(), asyncio.get_running_loop()
    for name in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(name, stop.set)
    await stop.wait()


async def _lab(args) -> int:
    from .sim.control import ScenarioRunner

    lab = await Lab.start(port=args.port, interval=2.0)
    token = create_operator(lab.deployment.operator_file)
    runner = ScenarioRunner(lab, pace=args.pace)
    dashboard = Dashboard(
        lab.platform, OperatorAuth(lab.deployment.operator_file), port=args.dashboard_port, lab=runner
    )
    await dashboard.start()
    await lab.start_fleet()
    print(f"\n  TrustMesh lab is running: 1 gateway and {len(FLEET)} simulated devices")
    print(f"  Devices    tls://127.0.0.1:{lab.gateway.port}")
    print(f"  Dashboard  {dashboard.url}#token={token}")
    print("\n  Everything is temporary and is deleted when you press Ctrl+C.\n", flush=True)
    await _until_stopped()
    await runner.stop()
    await dashboard.stop()
    await lab.stop()
    return 0


async def _demo(args) -> int:
    from .sim.scenarios import SCENARIOS

    colour = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    paint = (lambda text, code: f"\033[{code}m{text}\033[0m") if colour else (lambda text, _: text)
    unknown = [s for s in args.scenario if s not in SCENARIOS]
    if unknown:
        print(f"Unknown scenario: {', '.join(unknown)}. Choose from: {', '.join(SCENARIOS)}", file=sys.stderr)
        return 2
    lab = await Lab.start(interval=0.5)
    await lab.start_fleet()
    failed = 0
    for scenario in [SCENARIOS[s] for s in args.scenario] or SCENARIOS.values():
        print(f"\n{paint(scenario.title, 1)}  [{scenario.id}]")

        def show(event: dict) -> None:
            if event["type"] == "step":
                print(f"  {paint(event['actor'].rjust(8), 2)}  {event['text']}")
            elif event["type"] == "check":
                mark = paint("PASS", 32) if event["passed"] else paint("FAIL", 31)
                print(f"      {mark}  {event['text']}  {paint('(' + event['observed'] + ')', 2)}")

        report = await scenario.run(lab, emit=show, pace=args.pace)
        failed += not report.passed
    total = len(args.scenario) or len(SCENARIOS)
    print(f"\n{total - failed} of {total} scenarios passed")
    await lab.stop()
    return 1 if failed else 0


def _init(args) -> int:
    deployment = Deployment.create(args.dir)
    token = create_operator(deployment.operator_file)
    print(f"Created a deployment in {args.dir}/")
    print(f"Operator token (shown once, store it in a password manager): {token}")
    return 0


def _import_releases(deployment: Deployment, platform) -> None:
    """Publish signed releases that ``trustmesh release`` put into the release folder."""
    for manifest in sorted((deployment.root / "releases").glob("*.manifest")):
        image = manifest.with_suffix(".img")
        try:
            platform.publish_release(manifest.read_bytes(), image.read_bytes() if image.exists() else None)
        except SecurityError as exc:
            logging.getLogger("trustmesh").warning("ignored %s: %s", manifest.name, exc)


async def _gateway(args) -> int:
    deployment = Deployment.load(args.dir)
    platform = open_platform(deployment, Policy.load(args.policy))
    _import_releases(deployment, platform)
    gateway = open_gateway(deployment, platform, args.host, args.port)
    tls = None
    if args.dashboard_host not in ("127.0.0.1", "localhost"):
        # The operator token must not cross a network in clear text.
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(deployment.gateway_cert_file, deployment.gateway_key_file)
    auth = OperatorAuth(deployment.operator_file)
    dashboard = Dashboard(platform, auth, host=args.dashboard_host, port=args.dashboard_port, tls=tls)
    await gateway.start()
    await dashboard.start()
    print(f"Devices    tls://{args.host}:{gateway.port}\nDashboard  {dashboard.url}", flush=True)
    await _until_stopped()
    await dashboard.stop()
    await gateway.stop()
    platform.store.close()
    return 0


def _release(args) -> int:
    parse_version(args.version)
    deployment = Deployment.load(args.dir)
    folder = deployment.root / "releases"
    folder.mkdir(exist_ok=True)
    target = folder / f"{args.model}-{args.version}"
    if args.esp32:
        from .esp32 import sign_reference

        manifest = sign_reference(deployment, args.esp32.read_bytes(), args.model, args.version, args.svn)
        target.with_name(target.name + ".manifest").write_bytes(manifest)
    else:
        role = next((r for r, p in PRODUCTS.items() if p.model == args.model), "custom")
        payload = args.payload.read_bytes() if args.payload else None
        signed = deployment.build_release(
            args.model, role, args.version, args.svn, notes=args.notes, payload=payload
        )
        target.with_name(target.name + ".img").write_bytes(signed.image)
        target.with_name(target.name + ".manifest").write_bytes(signed.manifest)
    info = release.verify(
        target.with_name(target.name + ".manifest").read_bytes(),
        keys.load_public(deployment.release_pub_file),
    )
    print(f"Signed {info.model} {info.version} (security version {info.svn})\nFWID {info.fwid.hex()}")
    print("The gateway publishes it at its next start.")
    return 0


async def _enroll(args) -> int:
    import aiohttp

    token = os.environ.get("TRUSTMESH_OPERATOR_TOKEN") or getpass.getpass("Operator token: ")
    jar = aiohttp.CookieJar(unsafe=True)  # unsafe: accept cookies from an IP address
    async with aiohttp.ClientSession(args.url, cookie_jar=jar) as session:
        requests = {
            "/api/login": {"token": token},
            "/api/enrollments": {"name": args.name, "role": args.role},
        }
        for path, body in requests.items():
            async with session.post(path, json=body) as response:
                answer = await response.json()
                if response.status != 200:
                    print(answer["message"], file=sys.stderr)
                    return 1
    print(answer["token"])
    return 0


async def _device(args) -> int:
    """One simulated device as its own process, with state that survives restarts."""
    deployment = Deployment.load(args.dir)
    path = deployment.root / "devices" / f"{args.name}.json"
    if path.exists():
        chip = SimulatedSoC.load(deployment, path)
    else:
        product = PRODUCTS[args.role]
        images = sorted((deployment.root / "releases").glob(f"{product.model}-*.img"))
        if not images:
            hint = f"trustmesh release {product.model} 1.0.0 1"
            print(f"No release for {product.model}. Run: {hint}", file=sys.stderr)
            return 1
        chip = SimulatedSoC.manufacture(deployment, product.model, images[-1].read_bytes())
        chip.path = path
        chip.save()
    token = base64.urlsafe_b64decode(args.token) if args.token else None
    agent = Agent(chip, Endpoint(args.host, args.port, deployment.mesh_cert_file), token=token)

    async def report() -> None:
        last = ""
        while True:
            await agent.wait_for(lambda s: f"{s.state}{s.error}" != last, 3600)  # noqa: B023 - awaited here
            last = f"{agent.status.state}{agent.status.error}"
            detail = ", ".join(agent.status.reasons) or agent.status.error
            state = agent.status.state or "offline"
            print(f"{args.name}: {state} score={agent.status.score} {detail}", flush=True)

    running = agent.start().task
    reporter, stopped = asyncio.create_task(report()), asyncio.create_task(_until_stopped())
    await asyncio.wait({running, stopped}, return_when=asyncio.FIRST_COMPLETED)
    refused = running.done()  # the gateway said something that asking again will not change
    await asyncio.sleep(0)  # let the reporter print the last status
    reporter.cancel()
    stopped.cancel()
    await agent.stop()
    return int(refused)


def _audit(args) -> int:
    deployment = Deployment.load(args.dir)
    store = Store(deployment.database_file, keys.load_private(deployment.audit_key_file))
    try:
        entries, signed = store.verify_audit(keys.load_public(deployment.audit_pub_file))
    except SecurityError as exc:
        print(f"TAMPERED: {exc}", file=sys.stderr)
        return 1
    print(f"Audit log is intact: {entries} entries, signed up to entry {signed}")
    return 0


def _esp32(args) -> int:
    from . import esp32

    certificate = esp32.provision(
        Deployment.load(args.dir),
        out=args.out,
        bootloader=args.bootloader.read_bytes(),
        token=base64.urlsafe_b64decode(args.token),
        host=args.host,
        port=args.port,
        assurance=Assurance[args.assurance.upper()],
        uds=args.uds.read_bytes() if args.uds else None,
        efuse_summary=esp32.load_summary(args.efuse_summary) if args.efuse_summary else None,
        ssid=args.wifi_ssid,
        password=os.environ.get("TRUSTMESH_WIFI_PASSWORD", ""),
    )
    print(f"Endorsed {certificate.subject.rfc4514_string()} as {args.assurance}")
    print(f"Wrote nvs.csv and uds.bin to {args.out}. Both hold secrets: delete them after use.")
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="trustmesh", description="Zero-trust IoT security platform")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("-v", "--verbose", action="store_true")
    commands = parser.add_subparsers(dest="command", required=True)

    def add(name: str, handler, text: str, *, directory: bool = True) -> argparse.ArgumentParser:
        sub = commands.add_parser(name, help=text, description=text)
        sub.set_defaults(handler=handler)
        if directory:
            sub.add_argument("--dir", type=Path, default=DEFAULT_DIR, help="deployment folder (default: var)")
        return sub

    sub = add("lab", _lab, "Run gateway, dashboard, simulated devices and attack lab", directory=False)
    sub.add_argument("--port", type=int, default=8443)
    sub.add_argument("--dashboard-port", type=int, default=8080)
    sub.add_argument("--pace", type=float, default=0.9, help="seconds between scenario steps")

    sub = add("demo", _demo, "Run attack scenarios in the terminal", directory=False)
    sub.add_argument("scenario", nargs="*", help="scenario ids (default: all)")
    sub.add_argument("--pace", type=float, default=0.0)

    add("init", _init, "Create keys, certificates and the operator token")

    sub = add("gateway", _gateway, "Run a gateway without the lab")
    sub.add_argument("--host", default="127.0.0.1")
    sub.add_argument("--port", type=int, default=8443)
    sub.add_argument("--dashboard-host", default="127.0.0.1")
    sub.add_argument("--dashboard-port", type=int, default=8080)
    sub.add_argument("--policy", type=Path)

    sub = add("release", _release, "Build and sign a firmware release")
    sub.add_argument("model")
    sub.add_argument("version")
    sub.add_argument("svn", type=int, help="security version number; raise it for security fixes")
    sub.add_argument("--notes", default="")
    source = sub.add_mutually_exclusive_group()
    source.add_argument("--payload", type=Path, help="application binary (default: simulated firmware)")
    source.add_argument("--esp32", type=Path, help="register an ESP-IDF application image as reference value")

    sub = add("enroll", _enroll, "Get a one-time enrollment token from a running gateway", directory=False)
    sub.add_argument("name")
    sub.add_argument("role")
    sub.add_argument("--url", default="http://127.0.0.1:8080")

    sub = add("device", _device, "Run one simulated device as its own process")
    sub.add_argument("name")
    sub.add_argument("role", choices=sorted(PRODUCTS))
    sub.add_argument("--token")
    sub.add_argument("--host", default="127.0.0.1")
    sub.add_argument("--port", type=int, default=8443)

    add("audit", _audit, "Verify the hash chain and signatures of the audit log")

    sub = add("esp32", _esp32, "Provision an ESP32-C3: device secret, certificate and settings")
    sub.add_argument("--bootloader", type=Path, required=True, help="bootloader.bin from the firmware build")
    sub.add_argument("--token", required=True, help="enrollment token from the gateway")
    sub.add_argument("--host", required=True, help="gateway address as the device sees it")
    sub.add_argument("--port", type=int, default=8443)
    sub.add_argument("--out", type=Path, required=True, help="output folder for the provisioning files")
    sub.add_argument("--assurance", choices=[a.name.lower() for a in Assurance], default="simulated")
    sub.add_argument("--uds", type=Path, help="device secret that is already in the eFuses (default: new)")
    sub.add_argument("--efuse-summary", type=Path, help="JSON from espefuse.py summary, needed for hardware")
    sub.add_argument("--wifi-ssid", default="", help="Wi-Fi name; the password is TRUSTMESH_WIFI_PASSWORD")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING, format="%(asctime)s %(name)s %(message)s"
    )
    logging.getLogger("asyncio").setLevel(logging.ERROR)
    try:
        result = args.handler(args)
        return asyncio.run(result) if asyncio.iscoroutine(result) else result
    except KeyboardInterrupt:
        return 130
    except (SecurityError, FileNotFoundError, FileExistsError, ValueError) as exc:
        print(f"trustmesh: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

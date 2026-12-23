"""Platform core: enrollment, appraisal, trust state and operator actions.

This module knows nothing about sockets or HTTP. The device server and the dashboard API both call it,
so there is exactly one place where a device can gain or lose trust.
"""

from __future__ import annotations

import base64
import logging
import re
import secrets
import time
from collections import Counter, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from statistics import quantiles
from typing import Protocol

from cryptography import x509

from .. import ear, firmware, release, verifier
from ..ear import AttestationResult, Claim, Tier, tier_of
from ..errors import SecurityError
from ..evidence import continuity_genesis, continuity_next
from ..keys import PrivateKey, PublicKey
from ..pki import Assurance, DeviceIdentity
from ..policy import Decision, Policy, State, hold_reason
from ..store import Device, Store
from ..trust import ZERO, Reputation, Score, score
from ..verifier import Appraisal, Catalogue, Challenge, Known, ReleaseStatus
from .events import Hub

_log = logging.getLogger("trustmesh.audit")

NAME = re.compile(r"[a-z0-9][a-z0-9-]{1,30}")
# Only a new enrollment token can settle which copy of an identity is the real one.
NEEDS_REENROLLMENT = frozenset({"identity.clone_suspected", "identity.state_rolled_back"})
FIRMWARE_FIXABLE = frozenset({"firmware.rollback", "firmware.withdrawn"})


@dataclass(frozen=True)
class Anchors:
    """The only keys the gateway trusts. All public: no signing key for devices or firmware is here."""

    manufacturer: x509.Certificate
    firmware_key: PublicKey
    release_key: PublicKey


class Link(Protocol):
    """A live device connection, as the platform sees it."""

    def close(self, code: str, message: str) -> None: ...
    def request_attestation(self) -> None: ...
    def offer(self, fwid: bytes) -> None: ...


@dataclass
class Runtime:
    """What is known about a device right now. It is rebuilt by attestation, never loaded from disk."""

    result: AttestationResult | None = None
    appraisal: Appraisal | None = None
    identity: DeviceIdentity | None = None
    score: Score = ZERO
    link: Link | None = None
    peer: str = ""
    readings: dict[str, dict] = field(default_factory=dict)
    history: deque = field(default_factory=lambda: deque(maxlen=120))


class Platform:
    def __init__(
        self,
        store: Store,
        policy: Policy,
        anchors: Anchors,
        verifier_key: PrivateKey,
        *,
        clock: Callable[[], float] = time.time,
    ):
        self.store = store
        self.policy = policy
        self.anchors = anchors
        self.clock = clock
        self.hub = Hub()
        self.counters: Counter[str] = Counter()
        self.appraisal_ms: deque[float] = deque(maxlen=500)
        self._verifier_key = verifier_key
        self._runtime: dict[str, Runtime] = {}
        self._catalogues: dict[str, Catalogue] = {}

    # --- audit and views ---------------------------------------------------------------------

    def log(self, kind: str, severity: str, device: str | None = None, **detail) -> None:
        entry = self.store.audit(self.clock(), kind, severity, device, detail)
        _log.info("%s %s %s", kind, device or "-", detail.get("message", ""))
        self.hub.publish("audit", self.name_entry(entry.to_dict()))

    def name_entry(self, entry: dict) -> dict:
        device = self.store.device(entry["device"]) if entry["device"] else None
        return {**entry, "name": device.name if device else None}

    def runtime(self, device_id: str) -> Runtime:
        return self._runtime.setdefault(device_id, Runtime())

    def view(self, device: Device) -> dict:
        """Everything the dashboard shows about one device."""
        rt = self.runtime(device.id)
        result, now = rt.result, self.clock()
        tcb = rt.identity.tcb if rt.identity else None
        return {
            "id": device.id,
            "name": device.name,
            "role": device.role,
            "model": device.model,
            "state": device.state,
            "hold": device.hold,
            "online": rt.link is not None,
            "peer": rt.peer,
            "assurance": device.assurance,
            "assurance_label": Assurance(device.assurance).label,
            "platform": rt.appraisal.evidence.platform if rt.appraisal and rt.appraisal.evidence else None,
            "score": rt.score.to_dict(),
            "history": list(rt.history),
            "enrolled_at": device.enrolled_at,
            "last_seen": device.last_seen,
            "boot_count": device.boot_count,
            "device_key": device.fingerprint.hex(),
            "firmware": tcb and {"version": tcb.version, "svn": tcb.svn, "fwid": tcb.fwid.hex()},
            "latest": self._is_latest(rt),
            "attestation": result
            and {
                "status": result.status.label,
                "vector": {
                    c.label: {"value": result.vector[c], "tier": tier_of(result.vector[c]).label}
                    if c in result.vector
                    else None
                    for c in Claim
                },
                "reasons": [
                    {"code": r.code, "message": r.message, "tier": r.tier.label} for r in rt.appraisal.reasons
                ],
                "issued_at": result.issued_at,
                "expires_at": result.expires_at,
                "expired": now >= result.expires_at,
            },
            "readings": rt.readings,
        }

    def stats(self) -> dict:
        samples = list(self.appraisal_ms)
        cuts = quantiles(samples, n=20) if len(samples) >= 2 else samples * 19
        return {
            "counters": dict(self.counters),
            "appraisal_ms": {"p50": round(cuts[9], 2), "p95": round(cuts[18], 2)} if cuts else None,
        }

    def _publish(self, device: Device) -> None:
        self.hub.publish("device", self.view(device))

    # --- enrollment --------------------------------------------------------------------------

    def issue_token(self, name: str, role: str) -> str:
        """Operator action: allow one unknown device to join under this name and role."""
        if not NAME.fullmatch(name):
            raise SecurityError("enrollment.bad_name", "Use 2-31 lowercase letters, digits and hyphens")
        if role not in self.policy.roles:
            raise SecurityError("enrollment.bad_role", f"Unknown role {role!r}")
        if self.store.name_taken(name):
            raise SecurityError("enrollment.name_taken", f"The name {name} is in use")
        return self._new_token(name, role, None)

    def issue_reenrollment_token(self, device_id: str) -> str:
        device = self._existing(device_id)
        if device.state is State.REVOKED:
            raise SecurityError("identity.revoked", "Revocation is permanent")
        return self._new_token(device.name, device.role, device.id)

    def _new_token(self, name: str, role: str, device_id: str | None) -> str:
        token = secrets.token_bytes(24)
        expires = self.clock() + self.policy.enrollment_token_lifetime
        self.store.add_token(token, name, role, device_id, expires)
        self.log("enrollment.token_issued", "info", device_id, name=name, role=role)
        return base64.urlsafe_b64encode(token).decode()

    def admit(self, identity: DeviceIdentity, token: bytes | None) -> Device:
        """Decide whether a proven identity belongs to this network. Identity alone is not enough."""
        device, now = self.store.device(identity.id), self.clock()
        if device is not None and device.state is State.REVOKED:
            self.log("identity.revoked", "critical", device.id, model=identity.model)
            raise SecurityError("identity.revoked", "This device has been revoked")
        if device is None and token is None:
            self.log("enrollment.unregistered", "warning", None, ueid=identity.id, model=identity.model)
            raise SecurityError("enrollment.unregistered", "Genuine device, but nobody enrolled it here")
        if token is not None:
            try:
                name, role = self.store.consume_token(token, identity.id, now)
                if device is None and self.store.name_taken(name):
                    raise SecurityError("enrollment.name_taken", f"The name {name} is in use")
            except SecurityError as exc:
                self.log(exc.code, "warning", device and device.id, ueid=identity.id, reason=str(exc))
                raise
            if device is None:
                device = Device(
                    id=identity.id,
                    name=name,
                    role=role,
                    model=identity.model,
                    fingerprint=identity.device_fingerprint,
                    assurance=int(identity.assurance),
                    state=State.PENDING,
                    hold=None,
                    continuity=continuity_genesis(token),
                    continuity_prev=None,
                    boot_count=0,
                    reputation=1.0,
                    reputation_at=now,
                    enrolled_at=now,
                    last_seen=now,
                )
                self.store.add_device(device)
                self.log("enrollment.completed", "good", device.id, role=role, model=identity.model)
            else:
                device.continuity, device.continuity_prev = continuity_genesis(token), None
                device.boot_count, device.hold = 0, None
                self.log("enrollment.renewed", "good", device.id)
        device.assurance, device.last_seen = int(identity.assurance), now
        self.store.save_device(device)
        return device

    # --- connections -------------------------------------------------------------------------

    def attach(self, device_id: str, link: Link, peer: str, identity: DeviceIdentity) -> None:
        rt = self.runtime(device_id)
        if rt.link is not None:  # a reconnect, or a clone: the continuity chain will tell which
            self.log("identity.session_replaced", "warning", device_id, old=rt.peer, new=peer)
            rt.link.close("session.replaced", "A newer connection uses this identity")
        rt.link, rt.peer, rt.identity = link, peer, identity
        rt.result = rt.appraisal = None  # a new connection starts with no trust at all
        rt.score = ZERO
        self._publish(self._existing(device_id))

    def detach(self, device_id: str, link: Link) -> None:
        rt = self._runtime.get(device_id)
        if rt is None or rt.link is not link:
            return  # removed, or already replaced by a newer connection
        rt.link = rt.result = None
        rt.score = ZERO
        device = self._existing(device_id)
        device.last_seen = self.clock()
        self.store.save_device(device)
        self._publish(device)

    # --- attestation -------------------------------------------------------------------------

    def catalogue(self, model: str) -> Catalogue:
        if model not in self._catalogues:
            releases = {}
            for fwid, release_model, manifest, status in self.store.releases():
                if release_model == model:  # signatures are checked again on every load from disk
                    releases[fwid] = (
                        release.verify(manifest, self.anchors.release_key),
                        ReleaseStatus(status),
                    )
            self._catalogues[model] = Catalogue(releases, self.store.minimum_svn(model))
        return self._catalogues[model]

    def _is_latest(self, rt: Runtime) -> bool:
        if rt.identity is None:
            return False
        latest = self.catalogue(rt.identity.model).latest
        return latest is not None and latest.fwid == rt.identity.tcb.fwid

    def appraise(
        self, device_id: str, message: bytes, challenge: Challenge
    ) -> tuple[Device, Appraisal, bytes]:
        """Verifier, then relying party: appraise, sign, check the signed result, then change state."""
        started = time.perf_counter()
        device, rt, now = self._existing(device_id), self.runtime(device_id), self.clock()
        heads = (device.continuity,) + ((device.continuity_prev,) if device.continuity_prev else ())
        appraisal = verifier.appraise(
            message,
            identity=rt.identity,
            challenge=challenge,
            known=Known(device.id, heads, device.boot_count),
            catalogue=self.catalogue(rt.identity.model),
            now=now,
            result_lifetime=self.policy.result_lifetime,
        )
        token = appraisal.result.sign(self._verifier_key)
        rt.result = ear.verify(
            token, self._verifier_key.public_key(), now=now, nonce=challenge.nonce, ueid=device.id
        )
        rt.appraisal = appraisal
        if appraisal.continuity_used is not None:
            device.continuity_prev = appraisal.continuity_used
            device.continuity = continuity_next(appraisal.continuity_used, challenge.nonce, message)
            device.boot_count = appraisal.evidence.boot_count
        device.last_seen = now
        self.appraisal_ms.append((time.perf_counter() - started) * 1000)
        self.counters[f"attestation.{appraisal.result.status.label}"] += 1

        new_hold = hold_reason(appraisal)
        if new_hold and not device.hold:
            device.hold = new_hold
        if appraisal.result.status is not Tier.AFFIRMING:
            self.log(
                "attestation.failed"
                if appraisal.result.status is Tier.CONTRAINDICATED
                else "attestation.warning",
                "critical" if appraisal.result.status is Tier.CONTRAINDICATED else "warning",
                device.id,
                reasons=[r.code for r in appraisal.reasons],
                message=appraisal.reasons[0].message,
                version=rt.identity.tcb.version,
            )
        self._evaluate(device, first=True)
        return device, appraisal, token

    def acknowledge(self, device_id: str) -> None:
        """The device stored the new chain head, so the old one stops being acceptable."""
        device = self._existing(device_id)
        if device.continuity_prev is not None:
            device.continuity_prev = None
            self.store.save_device(device)

    def _evaluate(self, device: Device, *, first: bool = False) -> None:
        """Recompute score and state. Apart from an operator's revoke or quarantine, only this method
        changes ``device.state``."""
        rt, now = self.runtime(device.id), self.clock()
        if rt.result is None:
            self.store.save_device(device)
            return
        rt.score = score(
            rt.result,
            is_latest=self._is_latest(rt),
            reputation=device.standing,
            now=now,
            half_life=self.policy.reputation_half_life,
        )
        state = self.policy.next_state(device.state, device.hold is not None, rt.score, rt.result.status)
        misbehaved = (
            state is State.QUARANTINED
            and device.hold is None
            and rt.result.status is not Tier.CONTRAINDICATED
            and rt.score.posture * rt.score.reputation < self.policy.restricted_at
        )
        if misbehaved:
            device.hold = "behaviour.untrusted"
        if first or not rt.history or now - rt.history[-1][0] >= 2:
            rt.history.append((round(now, 1), rt.score.total))
        if state is not device.state:
            old, device.state = device.state, state
            severity = {State.TRUSTED: "good", State.RESTRICTED: "warning"}.get(state, "critical")
            self.log(
                f"state.{state}", severity, device.id, previous=old, score=rt.score.total, hold=device.hold
            )
        self.store.save_device(device)
        self._publish(device)

    def tick(self) -> None:
        """Called every second or two: freshness decays and reputation heals without any event."""
        for device in self.store.devices():
            if self.runtime(device.id).link is not None:
                self._evaluate(device)
        self.hub.publish("stats", self.stats())

    def incident(self, device_id: str, kind: str, message: str) -> None:
        device, now = self._existing(device_id), self.clock()
        standing = device.standing.after(kind, now, self.policy.reputation_half_life)
        device.reputation, device.reputation_at = standing.value, standing.updated_at
        self.counters[f"incident.{kind}"] += 1
        self.log(kind, "warning", device.id, message=message, reputation=round(standing.value, 2))
        self._evaluate(device)

    # --- enforcement -------------------------------------------------------------------------

    def _live_score(self, device: Device) -> tuple[Runtime, bool]:
        rt = self.runtime(device.id)
        return rt, rt.result is not None and self.clock() < rt.result.expires_at

    def telemetry(self, device_id: str, topic: str, data: object) -> Decision:
        device = self._existing(device_id)
        rt, fresh = self._live_score(device)
        decision = self.policy.may_publish(device.role, device.state, topic)
        if decision.allow and not fresh:
            decision = Decision(False, "policy.stale", "Attestation has expired")
        if decision.allow and (problem := self.policy.implausible(topic, data)):
            decision = Decision(False, "telemetry.implausible", problem)
        self.counters["telemetry.accepted" if decision.allow else "telemetry.denied"] += 1
        if decision.code in ("policy.denied", "telemetry.implausible"):
            self.incident(device.id, decision.code, decision.message)
        elif decision.allow:
            rt.readings[topic] = {"at": self.clock(), "data": data}
            self.hub.publish("reading", {"id": device.id, "topic": topic, "data": data, "at": self.clock()})
        return decision

    def authorize_request(self, device_id: str, target_name: str, action: str) -> tuple[Decision, str | None]:
        """Check both ends of a device-to-device command. Returns the decision and the target's id."""
        device = self._existing(device_id)
        rt, fresh = self._live_score(device)
        target = next((d for d in self.store.devices() if d.name == target_name), None)
        decision = self.policy.may_request(
            device.role, device.state, rt.score.total, Assurance(device.assurance), action
        )
        if decision.allow and not fresh:
            decision = Decision(False, "policy.stale", "Attestation has expired")
        if decision.allow:
            if target is None or not self._live_score(target)[1]:
                decision = Decision(False, "policy.target", "Target is unknown, offline or not attested")
            else:
                decision = self.policy.may_receive(target.role, target.state, action)
        self.counters["command.allowed" if decision.allow else "command.denied"] += 1
        if decision.code == "policy.denied":
            self.incident(device.id, decision.code, f"{decision.message} on {target_name}")
        else:
            self.log(
                "command.allowed" if decision.allow else "command.denied",
                "good" if decision.allow else "warning",
                device.id,
                action=action,
                target=target_name,
                message=decision.message,
            )
        return decision, target.id if decision.allow else None

    # --- operator actions --------------------------------------------------------------------

    def _existing(self, device_id: str) -> Device:
        device = self.store.device(device_id)
        if device is None:
            raise SecurityError("device.unknown", "No such device")
        return device

    def quarantine(self, device_id: str) -> None:
        device = self._existing(device_id)
        if device.state is State.REVOKED:
            raise SecurityError("identity.revoked", "Revocation is permanent")
        device.hold, device.state = "operator", State.QUARANTINED
        self.store.save_device(device)
        self.log("operator.quarantined", "warning", device.id)
        self._evaluate(device)
        self._publish(device)

    def release_hold(self, device_id: str) -> None:
        """Lift a hold. The device stays quarantined until a new attestation proves it is clean."""
        device = self._existing(device_id)
        if device.hold is None:
            raise SecurityError("device.no_hold", "This device is not on hold")
        if device.hold in NEEDS_REENROLLMENT:
            raise SecurityError(
                "device.needs_reenrollment", "Identity is in doubt: issue a re-enrollment token instead"
            )
        self.log("operator.released", "info", device.id, hold=device.hold)
        clean = Reputation(1.0, self.clock())
        device.hold, device.reputation, device.reputation_at = None, clean.value, clean.updated_at
        self.store.save_device(device)
        self._publish(device)
        if link := self.runtime(device.id).link:
            link.request_attestation()

    def revoke(self, device_id: str) -> None:
        device = self._existing(device_id)
        device.state, device.hold = State.REVOKED, "operator"
        self.store.save_device(device)
        self.log("operator.revoked", "critical", device.id)
        rt = self.runtime(device.id)
        rt.result, rt.score = None, ZERO
        if rt.link:
            rt.link.close("identity.revoked", "This device has been revoked")
        self._publish(device)

    def remove(self, device_id: str) -> None:
        """Forget a device. A revoked device keeps its record, or it could simply enroll again."""
        device = self._existing(device_id)
        if device.state is State.REVOKED:
            raise SecurityError("identity.revoked", "Revoked devices stay on record")
        self._forget(device)

    def _forget(self, device: Device) -> None:
        rt = self._runtime.pop(device.id, None)
        if rt and rt.link:
            rt.link.close("device.removed", "This device was removed from the network")
        self.store.delete_device(device.id)
        self.log("operator.removed", "info", None, ueid=device.id, removed=device.name)
        self.hub.publish("removed", {"id": device.id})

    def reattest(self, device_id: str) -> None:
        link = self.runtime(self._existing(device_id).id).link
        if link is None:
            raise SecurityError("device.offline", "The device is offline")
        link.request_attestation()

    def offer_update(self, device_id: str) -> str:
        device = self._existing(device_id)
        rt = self.runtime(device.id)
        latest = self.catalogue(device.model).latest
        if rt.link is None or rt.result is None:
            raise SecurityError("device.offline", "The device is offline")
        if latest is None or self._is_latest(rt):
            raise SecurityError("firmware.current", "The device already runs the latest release")
        if not self.store.image(latest.fwid):
            raise SecurityError("firmware.no_image", "This release is a reference value without an image")
        rt.link.offer(latest.fwid)
        self.log("firmware.offered", "info", device.id, version=latest.version, svn=latest.svn)
        return latest.version

    # --- releases ----------------------------------------------------------------------------

    def publish_release(self, manifest: bytes, image_bytes: bytes | None) -> release.Release:
        """Accept a release only when two independent keys agree: build key and release authority.

        Without an image the manifest is a reference value only. That is the ESP32 case: the chip's own
        secure boot checks the build signature, and updates are not delivered by this gateway.
        """
        info = release.verify(manifest, self.anchors.release_key)
        if image_bytes is not None:
            image = firmware.verify(image_bytes, self.anchors.firmware_key, model=info.model)
            if not info.matches(image):
                raise SecurityError("release.mismatch", "Manifest describes a different image")
        if info.svn < self.store.minimum_svn(info.model):
            raise SecurityError("firmware.rollback", "Release is older than the required minimum")
        if self.store.add_release(info.fwid, info.model, manifest, image_bytes or b"", self.clock()):
            self.log("release.published", "info", model=info.model, version=info.version, svn=info.svn)
        self._releases_changed(info.model)
        return info

    def withdraw_release(self, fwid: bytes) -> None:
        found = next(((m, man) for f, m, man, _ in self.store.releases() if f == fwid), None)
        if found is None:
            raise SecurityError("release.unknown", "No such release")
        info = release.verify(found[1], self.anchors.release_key)
        self.store.set_release_status(fwid, ReleaseStatus.WITHDRAWN)
        self.log("release.withdrawn", "warning", model=info.model, version=info.version)
        self._releases_changed(info.model)

    def raise_minimum(self, model: str, svn: int) -> None:
        latest = self.catalogue(model).latest
        if latest is None or svn > latest.svn:
            raise SecurityError("release.minimum", "The minimum cannot exceed the newest active release")
        self.store.raise_minimum_svn(model, svn)
        self.log("release.minimum_raised", "warning", model=model, svn=self.store.minimum_svn(model))
        self._releases_changed(model)

    def _releases_changed(self, model: str) -> None:
        """A new verdict about firmware applies now, not at the next scheduled attestation."""
        self._catalogues.pop(model, None)
        for device in self.store.devices():
            if device.model == model and (link := self.runtime(device.id).link):
                link.request_attestation()
        self.hub.publish("releases", self.release_views())

    def release_views(self) -> list[dict]:
        views = []
        for _, model, manifest, status in self.store.releases():
            info = release.verify(manifest, self.anchors.release_key)
            minimum = self.store.minimum_svn(model)
            views.append(
                {
                    "fwid": info.fwid.hex(),
                    "model": model,
                    "version": info.version,
                    "svn": info.svn,
                    "status": "blocked" if info.svn < minimum else status,
                    "minimum_svn": minimum,
                    "notes": info.notes,
                    "released_at": info.released_at,
                }
            )
        return views

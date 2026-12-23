"""The verifier, one rule at a time. It is a pure function, so no network is needed."""

from __future__ import annotations

import dataclasses

import pytest

from trustmesh import ear, firmware, keys, release
from trustmesh.dice import FLAG_DEBUG, FLAG_NOT_SECURE, TcbInfo
from trustmesh.ear import Claim, Tier
from trustmesh.errors import SecurityError
from trustmesh.evidence import BootConfig, Evidence, channel_binding, continuity_genesis, continuity_next
from trustmesh.pki import Assurance, DeviceIdentity
from trustmesh.policy import hold_reason
from trustmesh.verifier import Catalogue, Challenge, Known, ReleaseStatus, appraise

NOW = 1_800_000_000.0
ALIAS, VERIFIER = keys.generate(), keys.generate()
BUILD = keys.generate()
IMAGES = {
    svn: firmware.parse(
        firmware.build(b"app", version=f"1.{svn}.0", security_counter=svn, model="TM-ENV-1", key=BUILD)
    )[0]
    for svn in (1, 2, 3)
}
UEID = b"\x01" + bytes(16)
HEAD = continuity_genesis(b"token")


def entry(svn: int, status=ReleaseStatus.ACTIVE):
    image = IMAGES[svn]
    return image.digest, (
        release.Release("TM-ENV-1", image.version, svn, image.digest, len(image.raw), svn),
        status,
    )


class Case:
    """A correct attestation. Tests change one thing and look at the verdict."""

    def __init__(self, svn: int = 2, flags: frozenset = frozenset(), assurance=Assurance.SIMULATED):
        image = IMAGES[svn]
        self.identity = DeviceIdentity(
            ueid=UEID,
            device_fingerprint=bytes(32),
            model="TM-ENV-1",
            assurance=assurance,
            tcb=TcbInfo("TrustMesh Labs", "TM-ENV-1", image.version, svn, image.digest, flags=flags),
            alias_key=ALIAS.public_key(),
        )
        self.challenge = Challenge(b"n" * 32, b"s" * 16, b"gateway certificate", NOW - 0.1, 10)
        self.known = Known(UEID.hex(), (HEAD,), 3)
        self.catalogue = Catalogue(dict([entry(1), entry(2)]), minimum_svn=1)
        self.evidence = Evidence(
            nonce=self.challenge.nonce,
            ueid=UEID,
            model="TM-ENV-1",
            uptime=5,
            debug=2,
            boot_count=3,
            boot_seed=bytes(32),
            software="temperature-sensor",
            version=image.version,
            firmware=image.digest,
            binding=channel_binding(b"gateway certificate", keys.fingerprint(ALIAS.public_key()), b"s" * 16),
            continuity=HEAD,
            boot=BootConfig(True, True, svn),
        )

    def judge(self, message: bytes | None = None, signer=ALIAS, **evidence_changes):
        changed = dataclasses.replace(self.evidence, **evidence_changes)
        return appraise(
            message or changed.sign(signer),
            identity=self.identity,
            challenge=self.challenge,
            known=self.known,
            catalogue=self.catalogue,
            now=NOW,
            result_lifetime=60,
        )


def codes(appraisal) -> list[str]:
    return [r.code for r in appraisal.reasons]


def test_correct_evidence_is_affirming():
    verdict = Case().judge()
    assert verdict.result.status is Tier.AFFIRMING
    assert codes(verdict) == []
    assert verdict.continuity_used == HEAD
    assert verdict.is_latest


@pytest.mark.attack
@pytest.mark.parametrize(
    ("change", "code", "claim"),
    [
        ({"nonce": b"o" * 32}, "evidence.replayed", Claim.INSTANCE_IDENTITY),
        ({"binding": bytes(32)}, "evidence.relayed", Claim.INSTANCE_IDENTITY),
        ({"ueid": b"\x01" + b"x" * 16}, "identity.ueid_mismatch", Claim.INSTANCE_IDENTITY),
        ({"continuity": bytes(32)}, "identity.clone_suspected", Claim.INSTANCE_IDENTITY),
        ({"boot_count": 2}, "identity.state_rolled_back", Claim.INSTANCE_IDENTITY),
        ({"firmware": bytes(32)}, "firmware.measurement_forged", Claim.EXECUTABLES),
        ({"debug": 0}, "config.debug_enabled", Claim.CONFIGURATION),
    ],
)
def test_one_wrong_claim_is_contraindicated(change, code, claim):
    verdict = Case().judge(**change)
    assert codes(verdict) == [code]
    assert ear.tier_of(verdict.result.vector[claim]) is Tier.CONTRAINDICATED
    assert verdict.result.status is Tier.CONTRAINDICATED
    assert hold_reason(verdict) == code  # none of these heals without an operator


@pytest.mark.attack
def test_evidence_with_a_foreign_signature_says_nothing():
    verdict = Case().judge(signer=keys.generate())
    assert codes(verdict) == ["cose.signature"]
    assert verdict.evidence is None
    assert verdict.result.vector[Claim.INSTANCE_IDENTITY] == 99


@pytest.mark.attack
@pytest.mark.parametrize("junk", [b"\x00", b"\xa0", b"not cbor", b"\x84" + b"\x40" * 4])
def test_garbage_evidence_is_contraindicated(junk):
    assert Case().judge(junk).result.status is Tier.CONTRAINDICATED


def test_late_answer_is_refused():
    case = Case()
    case.challenge = dataclasses.replace(case.challenge, issued_at=NOW - 11)
    assert codes(case.judge()) == ["evidence.late"]


@pytest.mark.attack
def test_certified_flags_outrank_what_the_firmware_says():
    """The application claims that everything is locked. Its boot layer certified the opposite."""
    verdict = Case(flags=frozenset({FLAG_DEBUG, FLAG_NOT_SECURE})).judge()
    assert codes(verdict) == ["config.debug_enabled", "config.secure_boot_off"]


def test_secure_boot_off_is_a_warning_and_heals():
    verdict = Case(flags=frozenset({FLAG_NOT_SECURE})).judge()
    assert verdict.result.status is Tier.WARNING
    assert hold_reason(verdict) is None


@pytest.mark.attack
def test_unknown_firmware_is_contraindicated_even_with_perfect_evidence():
    verdict = Case(svn=3).judge()  # validly signed image, but no release manifest
    assert codes(verdict) == ["firmware.unknown"]


def test_old_firmware_is_a_rollback_that_an_update_can_heal():
    case = Case(svn=1)
    case.catalogue = dataclasses.replace(case.catalogue, minimum_svn=2)
    verdict = case.judge()
    assert codes(verdict) == ["firmware.rollback"]
    assert verdict.result.status is Tier.CONTRAINDICATED
    assert hold_reason(verdict) is None


def test_withdrawn_release_is_a_warning():
    case = Case()
    case.catalogue = Catalogue(dict([entry(1), entry(2, ReleaseStatus.WITHDRAWN)]), 1)
    verdict = case.judge()
    assert codes(verdict) == ["firmware.withdrawn"]
    assert verdict.result.status is Tier.WARNING
    assert not verdict.is_latest


@pytest.mark.attack
def test_certified_version_must_match_the_release():
    case = Case()
    case.identity = dataclasses.replace(case.identity, tcb=dataclasses.replace(case.identity.tcb, svn=9))
    assert codes(case.judge()) == ["firmware.svn_mismatch"]


# --- simulated versus hardware ------------------------------------------------------------------


@pytest.mark.parametrize("assurance", [Assurance.SIMULATED, Assurance.SOFTWARE])
def test_no_hardware_claim_without_a_hardware_endorsement(assurance):
    """The evidence says "secure boot on, flash encrypted". That is not proof, so nothing is asserted."""
    vector = Case(assurance=assurance).judge().result.vector
    assert Claim.HARDWARE not in vector
    assert Claim.STORAGE_OPAQUE not in vector


def test_hardware_claim_comes_from_the_endorsement():
    vector = Case(assurance=Assurance.HARDWARE).judge().result.vector
    assert vector[Claim.HARDWARE] == vector[Claim.STORAGE_OPAQUE] == 2


# --- continuity chain ---------------------------------------------------------------------------


@pytest.mark.attack
def test_two_copies_of_one_identity_cannot_both_follow_the_chain():
    case = Case()
    message = case.evidence.sign(ALIAS)
    head = continuity_next(HEAD, case.challenge.nonce, message)  # the original attests and moves on
    case.known = Known(UEID.hex(), (head,), 3)
    assert codes(case.judge(continuity=HEAD)) == ["identity.clone_suspected"]  # the copy is left behind
    assert codes(case.judge(continuity=head)) == []


def test_lost_acknowledgement_does_not_lock_a_device_out():
    """The gateway accepts the previous head too, until the device confirms that it stored the new one."""
    case = Case()
    case.known = Known(UEID.hex(), (b"new head".ljust(32), HEAD), 3)
    assert case.judge().continuity_used == HEAD


# --- attestation results ------------------------------------------------------------------------


def signed_result():
    result = Case().judge().result
    return result, result.sign(VERIFIER)


def test_result_round_trip():
    result, token = signed_result()
    key = VERIFIER.public_key()
    assert ear.verify(token, key, now=NOW, nonce=result.nonce, ueid=result.ueid) == result


@pytest.mark.attack
def test_result_for_someone_else_or_from_the_past_is_refused():
    result, token = signed_result()
    good = {"now": NOW, "nonce": result.nonce, "ueid": result.ueid}
    for change, code in (
        ({"now": NOW + 61}, "result.expired"),
        ({"nonce": b"other"}, "result.subject"),
        ({"ueid": "01ff"}, "result.subject"),
    ):
        with pytest.raises(SecurityError) as refused:
            ear.verify(token, VERIFIER.public_key(), **{**good, **change})
        assert refused.value.code == code
    with pytest.raises(SecurityError):
        ear.verify(token, keys.generate().public_key(), **good)
    with pytest.raises(SecurityError):
        ear.verify(Case().evidence.sign(VERIFIER), VERIFIER.public_key(), **good)

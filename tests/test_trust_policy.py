"""Trust score, state machine and access policy."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from trustmesh.ear import AttestationResult, Claim, Tier
from trustmesh.pki import Assurance
from trustmesh.policy import Policy, State
from trustmesh.trust import CONTRAINDICATED_CAP, INCIDENTS, Reputation, Score, score

POLICY = Policy.load()
NOW = 1_000_000.0
GOOD = {Claim.INSTANCE_IDENTITY: 2, Claim.CONFIGURATION: 2, Claim.EXECUTABLES: 3}


def result(vector=None, assurance=0, issued=NOW) -> AttestationResult:
    vector = GOOD if vector is None else vector
    return AttestationResult(
        "01", b"", vector, int(issued), int(issued) + 60, "", assurance, b"", "1.0.0", ()
    )


def rate(vector=None, *, now=NOW, latest=True, reputation=None, assurance=0) -> Score:
    return score(
        result(vector, assurance),
        is_latest=latest,
        reputation=reputation or Reputation(1.0, NOW),
        now=now,
        half_life=180,
    )


# --- score --------------------------------------------------------------------------------------


def test_best_score_depends_on_how_the_secret_is_kept():
    assert [rate(assurance=a).total for a in (0, 1, 2)] == [90, 94, 100]


def test_missing_attestation_is_zero():
    zero = score(None, is_latest=True, reputation=Reputation(), now=NOW, half_life=180)
    assert zero.total == 0


vectors = st.dictionaries(st.sampled_from(list(GOOD)), st.sampled_from([0, 2, 3, 32, 96, 99]))


@given(vectors, st.floats(0, 1), st.floats(0, 200), st.booleans(), st.integers(0, 2))
def test_score_is_always_in_range_and_never_averages_out_a_failure(vector, reputation, age, latest, level):
    rated = rate(
        vector, now=NOW + age, latest=latest, reputation=Reputation(reputation, NOW), assurance=level
    )
    assert 0 <= rated.total <= 100
    if any(v >= 96 for v in vector.values()):
        assert rated.total <= CONTRAINDICATED_CAP


@given(vectors, st.sampled_from(list(GOOD)), st.floats(0, 1))
def test_making_one_claim_worse_never_helps(vector, claim, reputation):
    before = rate({**vector, claim: 2}, reputation=Reputation(reputation, NOW))
    for worse in (32, 96):
        assert rate({**vector, claim: worse}, reputation=Reputation(reputation, NOW)).total <= before.total


def test_silence_lowers_the_score():
    ages = [rate(now=NOW + age).total for age in (0, 60, 75, 90, 105, 120)]
    assert ages[0] == ages[1] == 90
    assert ages == sorted(ages, reverse=True)
    assert ages[-1] == 0


@given(st.lists(st.tuples(st.sampled_from(sorted(INCIDENTS)), st.floats(0, 500)), max_size=12))
def test_reputation_stays_in_range_and_heals(incidents):
    reputation, now = Reputation(1.0, NOW), NOW
    for kind, wait in incidents:
        now += wait
        before = reputation.at(now, 180)
        reputation = reputation.after(kind, now, 180)
        assert 0 <= reputation.value <= before
    assert reputation.at(now + 180, 180) >= reputation.value
    assert reputation.at(now + 100_000, 180) == pytest.approx(1.0)


# --- state machine ------------------------------------------------------------------------------


def next_state(current: State, total: int, status=Tier.AFFIRMING, held=False) -> State:
    return POLICY.next_state(current, held, Score(total, total, 1.0, 1.0, {}, False), status)


@pytest.mark.parametrize("current", list(State))
@pytest.mark.parametrize("total", [0, 49, 50, 74, 75, 100])
@pytest.mark.parametrize("status", list(Tier))
@pytest.mark.parametrize("held", [False, True])
def test_state_machine_invariants(current, total, status, held):
    state = next_state(current, total, status, held)
    if current is State.REVOKED:
        assert state is State.REVOKED  # nothing leads out of revocation
        return
    if held or status is Tier.CONTRAINDICATED or total < POLICY.restricted_at:
        assert state is State.QUARANTINED
    if state is State.TRUSTED:
        assert status is Tier.AFFIRMING
        assert total >= POLICY.trusted_at


def test_climbing_back_needs_a_margin():
    assert next_state(State.TRUSTED, 75) is State.TRUSTED
    assert next_state(State.RESTRICTED, 75) is State.RESTRICTED
    assert next_state(State.RESTRICTED, 78) is State.TRUSTED


# --- access policy ------------------------------------------------------------------------------


@pytest.mark.parametrize("state", list(State))
def test_only_the_named_role_in_the_right_state_may_command(state):
    for role in (*POLICY.roles, "unknown-role"):
        for action in (*POLICY.actions, "lock.explode"):
            allowed = POLICY.may_request(role, state, 100, Assurance.HARDWARE, action).allow
            expected = role == "access-controller" and action in POLICY.actions and state is State.TRUSTED
            assert allowed is expected


@pytest.mark.parametrize("state", list(State))
def test_publishing_needs_the_role_and_a_good_state(state):
    good = state in (State.TRUSTED, State.RESTRICTED)
    assert POLICY.may_publish("camera", state, "camera.motion").allow is good
    assert not POLICY.may_publish("camera", state, "lock.state").allow
    assert not POLICY.may_publish("unknown-role", state, "camera.motion").allow


def test_sensitive_actions_need_score_and_assurance():
    assert not POLICY.may_request("access-controller", State.TRUSTED, 84, Assurance(0), "lock.unlock").allow
    strict = Policy(**{**vars(POLICY), "actions": {"lock.unlock": type(POLICY.actions["lock.unlock"])(85, Assurance.HARDWARE)}})  # fmt: skip
    for level in Assurance:
        decision = strict.may_request("access-controller", State.TRUSTED, 100, level, "lock.unlock")
        assert decision.allow is (level is Assurance.HARDWARE)


def test_commands_do_not_go_to_untrusted_targets():
    for state in State:
        assert POLICY.may_receive("smart-lock", state, "lock.lock").allow is (state is State.TRUSTED)
    assert not POLICY.may_receive("camera", State.TRUSTED, "lock.lock").allow


@pytest.mark.parametrize(
    "data",
    [
        {"celsius": 900},
        {"celsius": float("nan")},
        {"celsius": float("inf")},
        {"celsius": True},
        {"celsius": "20"},
        {"celsius": 20, "extra": 1},
        {},
        [],
        None,
    ],
)
def test_implausible_telemetry_is_recognized(data):
    assert POLICY.implausible("env.temperature", data)
    assert POLICY.implausible("env.temperature", {"celsius": 20.5}) is None


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('publish = ["env.air"]', 'publish = ["env.airr"]'),
        ('request = ["lock.lock", "lock.unlock"]', 'request = ["lock.open"]'),
        ("trusted_at = 75", "trusted_at = 40"),
        ("reattest_at = 0.75", "reattest_at = 1.5"),
    ],
)
def test_policy_with_a_mistake_does_not_load(tmp_path, old, new):
    from importlib import resources

    text = resources.files("trustmesh").joinpath("policy.toml").read_text()
    assert old in text
    (tmp_path / "policy.toml").write_text(text.replace(old, new))
    with pytest.raises(ValueError):
        Policy.load(tmp_path / "policy.toml")

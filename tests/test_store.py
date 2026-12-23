"""Persistence: one-time tokens, the rollback floor and the tamper-evident audit log."""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from trustmesh import keys
from trustmesh.errors import SecurityError
from trustmesh.store import CHECKPOINT_EVERY, Store

KEY = keys.generate()


@pytest.fixture
def path(tmp_path):
    return tmp_path / "state.db"


def filled(path, entries: int = CHECKPOINT_EVERY + 10) -> None:
    store = Store(path, KEY)
    for i in range(entries):
        store.audit(1000.0 + i, "test.event", "info", None, {"n": i})
    store.close()


def verify(path) -> tuple[int, int]:
    store = Store(path, KEY)
    try:
        return store.verify_audit(KEY.public_key())
    finally:
        store._db.close()  # without the checkpoint that close() writes


def test_token_works_once(path):
    store = Store(path, KEY)
    store.add_token(b"secret", "lobby", "camera", None, expires_at=100)
    assert store.consume_token(b"secret", "dev", now=50) == ("lobby", "camera")
    with pytest.raises(SecurityError):
        store.consume_token(b"secret", "dev", now=50)


@pytest.mark.attack
def test_expired_unknown_and_foreign_tokens_are_refused(path):
    store = Store(path, KEY)
    store.add_token(b"old", "a", "camera", None, expires_at=100)
    store.add_token(b"bound", "b", "camera", "device-1", expires_at=100)
    for token, device, now in ((b"old", "x", 100), (b"nope", "x", 1), (b"bound", "device-2", 1)):
        with pytest.raises(SecurityError) as refused:
            store.consume_token(token, device, now)
        assert refused.value.code == "enrollment.bad_token"
    assert store.consume_token(b"bound", "device-1", 1) == ("b", "camera")


@pytest.mark.attack
def test_two_devices_cannot_both_win_a_race_for_one_token(path):
    Store(path, KEY).add_token(b"secret", "lobby", "camera", None, expires_at=100)

    def attempt(i: int) -> bool:
        store = Store(path, KEY)
        store._db.execute("PRAGMA busy_timeout = 5000")
        try:
            store.consume_token(b"secret", f"device-{i}", now=1)
            return True
        except SecurityError:
            return False

    with ThreadPoolExecutor(8) as pool:
        assert sum(pool.map(attempt, range(24))) == 1


def test_token_is_stored_as_a_hash(path):
    store = Store(path, KEY)
    store.add_token(b"very-secret-token", "a", "camera", None, expires_at=100)
    store.close()
    assert b"very-secret-token" not in path.read_bytes()


def test_minimum_version_only_goes_up(path):
    store = Store(path, KEY)
    for svn in (3, 1, 2):
        store.raise_minimum_svn("TM-ENV-1", svn)
    assert store.minimum_svn("TM-ENV-1") == 3


# --- audit log ----------------------------------------------------------------------------------


def test_untouched_log_verifies_and_continues_after_a_restart(path):
    filled(path)
    filled(path, 5)
    entries, signed = verify(path)
    assert entries == signed == CHECKPOINT_EVERY + 15


@pytest.mark.attack
@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE audit SET detail = '{\"n\":999}' WHERE seq = 5",
        "UPDATE audit SET kind = 'harmless' WHERE seq = 5",
        "UPDATE audit SET at = 0 WHERE seq = 5",
        "UPDATE audit SET device = 'someone' WHERE seq = 5",
        "DELETE FROM audit WHERE seq = 5",
        "DELETE FROM audit WHERE seq = 1",
        "DELETE FROM audit WHERE seq > 60",
        "UPDATE audit SET seq = seq + 1000 WHERE seq = 74",
    ],
)
def test_edited_or_shortened_log_is_detected(path, statement):
    filled(path)
    with sqlite3.connect(path) as db:
        assert db.execute(statement).rowcount > 0
    with pytest.raises(SecurityError) as refused:
        verify(path)
    assert refused.value.code == "audit.tampered"


@pytest.mark.attack
def test_recomputing_the_whole_chain_is_detected_by_the_signature(path):
    """An attacker with write access can fix all hashes. The signed checkpoints still give it away."""
    filled(path)
    db = sqlite3.connect(path)
    head = b""
    rows = db.execute("SELECT seq, at, kind, severity, device, detail FROM audit ORDER BY seq").fetchall()
    from trustmesh import store as module

    head = module._GENESIS
    for seq, at, kind, severity, device, detail in rows:
        detail = '{"n":"forged"}' if seq == 5 else detail
        head = Store._link(head, seq, at, kind, severity, device, detail)
        db.execute("UPDATE audit SET detail = ?, hash = ? WHERE seq = ?", (detail, head, seq))
    db.commit()
    db.close()
    with pytest.raises(SecurityError, match="checkpoint"):
        verify(path)


@pytest.mark.attack
def test_checkpoints_signed_by_another_key_are_refused(path):
    filled(path)
    store = Store(path, KEY)
    with pytest.raises(SecurityError):
        store.verify_audit(keys.generate().public_key())

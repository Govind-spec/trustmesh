"""Operator login. A zero-trust network with an open admin panel would not be one."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from pathlib import Path

from ..keys import write_secret

_SCRYPT = {"n": 1 << 14, "r": 8, "p": 1}
SESSION_SECONDS = 8 * 3600


def create_operator(path: Path) -> str:
    """Create the operator credential. Only its salted hash is stored, so it is shown exactly once."""
    token, salt = secrets.token_urlsafe(24), secrets.token_bytes(16)
    digest = hashlib.scrypt(token.encode(), salt=salt, **_SCRYPT)
    write_secret(path, json.dumps({"salt": salt.hex(), "hash": digest.hex()}).encode())
    return token


class OperatorAuth:
    def __init__(self, path: Path):
        stored = json.loads(path.read_text())
        self._salt, self._hash = bytes.fromhex(stored["salt"]), bytes.fromhex(stored["hash"])
        self._sessions: dict[str, float] = {}
        self._failures: list[float] = []

    def login(self, token: str) -> str | None:
        """Return a session id, or None. Five wrong tokens in a minute close the door for that minute."""
        now = time.monotonic()
        self._failures = [t for t in self._failures if now - t < 60]
        if len(self._failures) >= 5:
            return None
        self._failures.append(now)  # counted before the slow hash, so parallel guesses are limited too
        digest = hashlib.scrypt(token.encode()[:256], salt=self._salt, **_SCRYPT)
        if not hmac.compare_digest(digest, self._hash):
            return None
        self._failures.remove(now)
        session = secrets.token_urlsafe(32)
        self._sessions = {s: t for s, t in self._sessions.items() if t > now}
        self._sessions[session] = now + SESSION_SECONDS
        return session

    def valid(self, session: str | None) -> bool:
        return session is not None and self._sessions.get(session, 0) > time.monotonic()

    def logout(self, session: str | None) -> None:
        self._sessions.pop(session or "", None)

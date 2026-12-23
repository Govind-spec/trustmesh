"""Persistent state (SQLite) and the tamper-evident audit log."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, fields
from pathlib import Path

from . import cbor, cose
from .errors import SecurityError
from .keys import PrivateKey, PublicKey, sha256
from .policy import State
from .trust import Reputation

_SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, role TEXT NOT NULL, model TEXT NOT NULL,
  fingerprint BLOB NOT NULL UNIQUE, assurance INTEGER NOT NULL, state TEXT NOT NULL, hold TEXT,
  continuity BLOB NOT NULL, continuity_prev BLOB, boot_count INTEGER NOT NULL DEFAULT 0,
  reputation REAL NOT NULL DEFAULT 1, reputation_at REAL NOT NULL DEFAULT 0,
  enrolled_at REAL NOT NULL, last_seen REAL NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE IF NOT EXISTS tokens (
  hash BLOB PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL, device_id TEXT,
  expires_at REAL NOT NULL, used_at REAL
) STRICT;
CREATE TABLE IF NOT EXISTS releases (
  fwid BLOB PRIMARY KEY, model TEXT NOT NULL, manifest BLOB NOT NULL, image BLOB NOT NULL,
  status TEXT NOT NULL, added_at REAL NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS minimums (model TEXT PRIMARY KEY, svn INTEGER NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY, at REAL NOT NULL, kind TEXT NOT NULL, severity TEXT NOT NULL,
  device TEXT, detail TEXT NOT NULL, hash BLOB NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS checkpoints (seq INTEGER PRIMARY KEY, token BLOB NOT NULL) STRICT;
"""

CHECKPOINT_EVERY = 64
_GENESIS = sha256(b"TrustMesh-audit-v1")


@dataclass
class Device:
    id: str
    name: str
    role: str
    model: str
    fingerprint: bytes
    assurance: int
    state: State
    hold: str | None
    continuity: bytes
    continuity_prev: bytes | None
    boot_count: int
    reputation: float
    reputation_at: float
    enrolled_at: float
    last_seen: float

    @property
    def standing(self) -> Reputation:
        return Reputation(self.reputation, self.reputation_at)


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    at: float
    kind: str
    severity: str
    device: str | None
    detail: dict

    def to_dict(self) -> dict:
        return {
            "seq": self.seq,
            "at": self.at,
            "kind": self.kind,
            "severity": self.severity,
            "device": self.device,
            "detail": self.detail,
        }


_DEVICE_COLUMNS = [f.name for f in fields(Device)]


class Store:
    def __init__(self, path: Path | str, audit_key: PrivateKey):
        self._db = sqlite3.connect(path, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.executescript(_SCHEMA)
        self._audit_key = audit_key
        row = self._db.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        self._seq, self._head = row if row else (0, _GENESIS)

    def close(self) -> None:
        if self._seq:
            self._checkpoint()
        self._db.close()

    # --- devices -----------------------------------------------------------------------------

    def _device(self, row: tuple | None) -> Device | None:
        if row is None:
            return None
        device = Device(*row)
        device.state = State(device.state)
        return device

    def device(self, device_id: str) -> Device | None:
        query = f"SELECT {', '.join(_DEVICE_COLUMNS)} FROM devices WHERE id = ?"  # noqa: S608 - constants
        return self._device(self._db.execute(query, (device_id,)).fetchone())

    def devices(self) -> list[Device]:
        query = f"SELECT {', '.join(_DEVICE_COLUMNS)} FROM devices ORDER BY enrolled_at, name"  # noqa: S608
        return [self._device(row) for row in self._db.execute(query)]

    def name_taken(self, name: str) -> bool:
        return self._db.execute("SELECT 1 FROM devices WHERE name = ?", (name,)).fetchone() is not None

    def add_device(self, device: Device) -> None:
        marks = ", ".join("?" * len(_DEVICE_COLUMNS))
        self._db.execute(
            f"INSERT INTO devices ({', '.join(_DEVICE_COLUMNS)}) VALUES ({marks})",  # noqa: S608 - constants
            [getattr(device, c) for c in _DEVICE_COLUMNS],
        )

    def save_device(self, device: Device) -> None:
        columns = _DEVICE_COLUMNS[1:]
        self._db.execute(
            f"UPDATE devices SET {', '.join(c + ' = ?' for c in columns)} WHERE id = ?",  # noqa: S608
            [*(getattr(device, c) for c in columns), device.id],
        )

    def delete_device(self, device_id: str) -> None:
        self._db.execute("DELETE FROM devices WHERE id = ?", (device_id,))

    # --- enrollment tokens -------------------------------------------------------------------

    def add_token(self, token: bytes, name: str, role: str, device_id: str | None, expires_at: float) -> None:
        self._db.execute(
            "INSERT INTO tokens (hash, name, role, device_id, expires_at) VALUES (?, ?, ?, ?, ?)",
            (sha256(token), name, role, device_id, expires_at),
        )

    def consume_token(self, token: bytes, device_id: str, now: float) -> tuple[str, str]:
        """Use a token up. One UPDATE decides, so two devices cannot both win a race for it."""
        row = self._db.execute(
            "UPDATE tokens SET used_at = ? WHERE hash = ? AND used_at IS NULL AND expires_at > ? "
            "AND (device_id IS NULL OR device_id = ?) RETURNING name, role",
            (now, sha256(token), now, device_id),
        ).fetchone()
        if row is None:
            raise SecurityError(
                "enrollment.bad_token", "Token is unknown, expired, used or not for this device"
            )
        return row

    # --- releases ----------------------------------------------------------------------------

    def add_release(self, fwid: bytes, model: str, manifest: bytes, image: bytes, now: float) -> bool:
        cursor = self._db.execute(
            "INSERT OR IGNORE INTO releases VALUES (?, ?, ?, ?, 'active', ?)",
            (fwid, model, manifest, image, now),
        )
        return cursor.rowcount == 1

    def releases(self) -> list[tuple[bytes, str, bytes, str]]:
        return self._db.execute(
            "SELECT fwid, model, manifest, status FROM releases ORDER BY model, added_at"
        ).fetchall()

    def image(self, fwid: bytes) -> bytes | None:
        row = self._db.execute("SELECT image FROM releases WHERE fwid = ?", (fwid,)).fetchone()
        return row[0] if row else None

    def set_release_status(self, fwid: bytes, status: str) -> bool:
        return self._db.execute("UPDATE releases SET status = ? WHERE fwid = ?", (status, fwid)).rowcount == 1

    def minimum_svn(self, model: str) -> int:
        row = self._db.execute("SELECT svn FROM minimums WHERE model = ?", (model,)).fetchone()
        return row[0] if row else 0

    def raise_minimum_svn(self, model: str, svn: int) -> None:
        """The minimum only ever goes up, like a rollback fuse."""
        self._db.execute(
            "INSERT INTO minimums VALUES (?, ?) "
            "ON CONFLICT(model) DO UPDATE SET svn = max(svn, excluded.svn)",
            (model, svn),
        )

    # --- audit log ---------------------------------------------------------------------------

    @staticmethod
    def _link(prev: bytes, seq: int, at: float, kind: str, severity: str, device: str | None, detail: str):
        return sha256(prev, cbor.dumps([seq, at, kind, severity, device, detail]))

    def audit(self, at: float, kind: str, severity: str, device: str | None, detail: dict) -> AuditEntry:
        """Append an entry whose hash covers the previous entry, so history cannot be edited quietly."""
        seq, text = self._seq + 1, json.dumps(detail, sort_keys=True, separators=(",", ":"))
        head = self._link(self._head, seq, at, kind, severity, device, text)
        self._db.execute(
            "INSERT INTO audit VALUES (?, ?, ?, ?, ?, ?, ?)", (seq, at, kind, severity, device, text, head)
        )
        self._seq, self._head = seq, head
        if seq % CHECKPOINT_EVERY == 0:
            self._checkpoint()
        return AuditEntry(seq, at, kind, severity, device, detail)

    def _checkpoint(self) -> None:
        """Sign the head. A bare hash chain could be recomputed by whoever can write the file."""
        payload = cbor.dumps({"head": self._head, "seq": self._seq})
        token = cose.sign1(self._audit_key, payload, cose.TYPE_CHECKPOINT)
        self._db.execute("INSERT OR REPLACE INTO checkpoints VALUES (?, ?)", (self._seq, token))

    def recent_audit(self, limit: int = 200, device: str | None = None) -> list[AuditEntry]:
        rows = self._db.execute(
            "SELECT seq, at, kind, severity, device, detail FROM audit "
            "WHERE ?1 IS NULL OR device = ?1 ORDER BY seq DESC LIMIT ?2",
            (device, limit),
        ).fetchall()
        return [AuditEntry(*row[:5], json.loads(row[5])) for row in rows]

    def verify_audit(self, key: PublicKey) -> tuple[int, int]:
        """Recompute the chain. Returns (entries, entries covered by a signature) or raises."""
        head, expected, heads = _GENESIS, 1, {}
        for seq, at, kind, severity, device, detail, stored in self._db.execute(
            "SELECT seq, at, kind, severity, device, detail, hash FROM audit ORDER BY seq"
        ):
            head = self._link(head, seq, at, kind, severity, device, detail)
            if seq != expected or head != stored:
                raise SecurityError("audit.tampered", f"audit entry {expected} was changed or removed")
            heads[seq], expected = head, expected + 1
        signed = 0
        for seq, token in self._db.execute("SELECT seq, token FROM checkpoints ORDER BY seq"):
            claims = cbor.loads_map(cose.verify1(token, key, cose.TYPE_CHECKPOINT))
            if claims != {"head": heads.get(seq), "seq": seq}:
                raise SecurityError("audit.tampered", f"signed checkpoint {seq} does not match the log")
            signed = seq
        return expected - 1, signed

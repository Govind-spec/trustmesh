"""Device protocol framing: a 4-byte big-endian length, then deterministic CBOR ``[type, body]``.

It runs inside TLS 1.3 with mutual authentication. TLS provides confidentiality, integrity, ordering
and replay protection for the records, so this layer adds none of its own cryptography.
"""

from __future__ import annotations

import asyncio
from enum import IntEnum

from . import cbor
from .errors import DecodeError

ALPN = "trustmesh/1"
MAX_FRAME_UNATTESTED = 8 << 10
MAX_FRAME = 64 << 10
CHUNK = 16 << 10


class Msg(IntEnum):
    HELLO = 1  # device: its DeviceID certificate and, once, an enrollment token
    CHALLENGE = 2  # gateway: nonce, session id, lifetime
    EVIDENCE = 3  # device: signed EAT
    RESULT = 4  # gateway: verdict, state and the signed EAR
    RESULT_ACK = 5  # device: continuity chain advanced
    TELEMETRY = 6
    ACK = 7  # gateway: outcome of TELEMETRY or REQUEST
    REQUEST = 8  # device: ask for an action on another device
    COMMAND = 9  # gateway: an authorized action to carry out
    COMMAND_DONE = 10
    FW_OFFER = 11  # gateway: signed release manifest
    FW_PULL = 12  # device: next chunk please
    FW_CHUNK = 13
    FW_STATUS = 14  # device: installed, or why it refused
    ERROR = 15  # gateway: reason, then close


def pack(kind: Msg, body: dict) -> bytes:
    payload = cbor.dumps([int(kind), body])
    return len(payload).to_bytes(4, "big") + payload


async def read(reader: asyncio.StreamReader, limit: int = MAX_FRAME) -> tuple[Msg, dict]:
    """Read one message. The length is checked before anything is buffered."""
    size = int.from_bytes(await reader.readexactly(4), "big")
    if not 0 < size <= limit:
        raise DecodeError(f"frame of {size} bytes")
    message = cbor.loads(await reader.readexactly(size), max_size=limit)
    if not isinstance(message, list) or len(message) != 2 or type(message[0]) is not int:
        raise DecodeError("message shape")
    if not isinstance(message[1], dict):
        raise DecodeError("message body")
    try:
        return Msg(message[0]), message[1]
    except ValueError as exc:
        raise DecodeError(f"unknown message type {message[0]}") from exc


def need(body: dict, key: str, kind: type, *, max_len: int | None = None):
    """Fetch a required field of exactly this type."""
    value = body.get(key)
    if type(value) is not kind or (max_len is not None and len(value) > max_len):
        raise DecodeError(f"field {key!r}")
    return value

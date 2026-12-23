"""Strict, deterministic CBOR (RFC 8949 section 4.2.1).

Every byte string that crosses a trust boundary is decoded here. A general CBOR decoder accepts many
encodings of the same value (indefinite lengths, over-long integers, duplicate map keys). That
flexibility is how parser-differential attacks start, so this module accepts exactly one encoding:

1. a bounded structural scan runs before any object is allocated, which stops length bombs and deep
   nesting;
2. ``cbor2`` decodes the value;
3. the value is re-encoded and must reproduce the input byte for byte.
"""

from __future__ import annotations

import math
import struct
from typing import Any

import cbor2

from .errors import DecodeError

MAX_DEPTH = 12
MAX_SIZE = 1 << 20


def _ordered(value: Any) -> Any:
    if isinstance(value, dict):
        items = [(cbor2.dumps(k), k, _ordered(v)) for k, v in value.items()]
        items.sort(key=lambda item: item[0])  # bytewise order of the encoded keys
        return {k: v for _, k, v in items}
    if isinstance(value, (list, tuple)):
        return [_ordered(v) for v in value]
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("NaN and infinity are outside the TrustMesh CBOR profile")
    if value is None or isinstance(value, (bool, int, float, str, bytes)):
        return value
    raise TypeError(f"type {type(value).__name__} is outside the TrustMesh CBOR profile")


def dumps(value: Any) -> bytes:
    """Encode deterministically. Floats are always binary64, which keeps the C encoder trivial."""
    return cbor2.dumps(_ordered(value))


def _scan(data: bytes, pos: int, depth: int) -> int:
    if depth > MAX_DEPTH:
        raise DecodeError("nesting too deep")
    if pos >= len(data):
        raise DecodeError("truncated")
    major, info = data[pos] >> 5, data[pos] & 0x1F
    pos += 1
    if info < 24:
        arg = info
    elif info <= 27:
        width = 1 << (info - 24)
        if pos + width > len(data):
            raise DecodeError("truncated")
        arg = int.from_bytes(data[pos : pos + width], "big")
        pos += width
    else:
        raise DecodeError("indefinite or reserved length")
    if major in (0, 1):
        return pos
    if major in (2, 3):
        if arg > len(data) - pos:
            raise DecodeError("string runs past the end")
        return pos + arg
    if major in (4, 5):
        count = arg * (major - 3)
        if count > len(data) - pos:  # every element needs at least one byte
            raise DecodeError("container runs past the end")
        for _ in range(count):
            pos = _scan(data, pos, depth + 1)
        return pos
    if major == 6:
        raise DecodeError("tags are not used")
    if info in (20, 21, 22, 27):  # false, true, null, binary64
        return pos
    raise DecodeError("unsupported simple value")


def loads(data: bytes, *, max_size: int = MAX_SIZE) -> Any:
    """Decode, or raise :class:`DecodeError` when ``data`` is not in the single accepted form."""
    if len(data) > max_size:
        raise DecodeError("too large")
    if _scan(data, 0, 0) != len(data):
        raise DecodeError("trailing bytes")
    try:
        value = cbor2.loads(data)
        canonical = dumps(value)
    except (cbor2.CBORError, ValueError, TypeError, struct.error, RecursionError) as exc:
        raise DecodeError(f"invalid CBOR: {exc}") from exc
    if canonical != data:
        raise DecodeError("not deterministically encoded")
    return value


def loads_map(data: bytes, *, max_size: int = MAX_SIZE) -> dict:
    value = loads(data, max_size=max_size)
    if not isinstance(value, dict):
        raise DecodeError("expected a map")
    return value

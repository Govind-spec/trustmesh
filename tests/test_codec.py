"""CBOR, COSE and framing: every parser that sees untrusted bytes."""

from __future__ import annotations

import asyncio
import math
import struct

import cbor2
import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from trustmesh import cbor, cose, keys, wire
from trustmesh.errors import DecodeError, SecurityError
from trustmesh.wire import Msg

KEY = keys.generate()

keys_ = st.one_of(st.integers(-(2**63), 2**63 - 1), st.text(max_size=8))
values = st.recursive(
    st.one_of(
        st.none(),
        st.booleans(),
        st.integers(-(2**63), 2**64 - 1),
        st.floats(allow_nan=False, allow_infinity=False),
        st.binary(max_size=40),
        st.text(max_size=20),
    ),
    lambda inner: st.one_of(st.lists(inner, max_size=4), st.dictionaries(keys_, inner, max_size=4)),
    max_leaves=12,
)


# --- CBOR ---------------------------------------------------------------------------------------


@given(values)
def test_cbor_round_trip(value):
    assert cbor.loads(cbor.dumps(value)) == value


@given(st.binary(max_size=200))
@settings(max_examples=2000)
@example(b"\x9b\xff\xff\xff\xff\xff\xff\xff\xff")  # array of 2^64-1 elements
@example(b"\xbb\x80\x00\x00\x00\x00\x00\x00\x00")  # map whose size doubles past 2^64
@example(b"\x5b\x7f\xff\xff\xff\xff\xff\xff\xff")  # byte string of 2^63-1 bytes
def test_cbor_accepts_one_encoding_or_refuses(data):
    """Whatever is accepted is the only encoding of its value. Nothing else may escape than DecodeError."""
    try:
        value = cbor.loads(data)
    except DecodeError:
        return
    assert cbor.dumps(value) == data


@pytest.mark.parametrize(
    ("data", "why"),
    [
        ("1817", "23 in two bytes"),
        ("190017", "23 in three bytes"),
        ("5f4101ff", "indefinite byte string"),
        ("9f01ff", "indefinite array"),
        ("bf6161 01ff", "indefinite map"),
        ("a2616101616102", "duplicate key"),
        ("a2616201616101", "keys out of order"),
        ("c11a514b67b0", "tag"),
        ("f90000", "half-precision float"),
        ("fa00000000", "single-precision float"),
        ("f7", "undefined"),
        ("f820", "simple value"),
        ("62c328", "invalid UTF-8"),
        ("0101", "trailing byte"),
        ("", "empty"),
        ("81" * 40 + "01", "nesting"),
    ],
)
def test_cbor_refuses_other_encodings(data, why):
    with pytest.raises(DecodeError):
        cbor.loads(bytes.fromhex(data))


def test_cbor_refuses_types_outside_the_profile():
    with pytest.raises(TypeError):
        cbor.dumps({"when": cbor2.CBORTag(1, 0)})
    for number in (math.nan, math.inf, -math.inf):
        with pytest.raises(ValueError):
            cbor.dumps(number)
        with pytest.raises(DecodeError):
            cbor.loads(b"\xfb" + struct.pack(">d", number))
    with pytest.raises(DecodeError):
        cbor.loads(b"\x00" * 100, max_size=10)


# --- COSE ---------------------------------------------------------------------------------------


def test_cose_round_trip_and_layout():
    message = cose.sign1(KEY, b"payload", cose.TYPE_EVIDENCE)
    assert cose.verify1(message, KEY.public_key(), cose.TYPE_EVIDENCE) == b"payload"
    protected, unprotected, payload, signature = cbor2.loads(message)
    assert cbor2.loads(protected)[1] == -7
    assert unprotected == {}
    assert payload == b"payload"
    assert len(signature) == 64  # r || s, not DER


@given(st.data())
def test_cose_any_changed_byte_is_refused(data):
    message = bytearray(cose.sign1(KEY, b"some payload", cose.TYPE_EVIDENCE))
    position = data.draw(st.integers(0, len(message) - 1))
    message[position] ^= data.draw(st.integers(1, 255))
    with pytest.raises(SecurityError):
        cose.verify1(bytes(message), KEY.public_key(), cose.TYPE_EVIDENCE)


def _header(**changes) -> bytes:
    header = {1: -7, 3: cose.TYPE_EVIDENCE, 4: bytes(16)}
    header.update({int(k[1:]): v for k, v in changes.items()})
    return cbor.dumps({k: v for k, v in header.items() if v is not None})


@pytest.mark.attack
@pytest.mark.parametrize(
    ("message", "code"),
    [
        ([_header(h1=-65535), {}, b"", bytes(64)], "cose.algorithm"),
        ([_header(h1=0), {}, b"", bytes(64)], "cose.algorithm"),
        ([_header(h1=None), {}, b"", bytes(64)], "cose.header"),
        ([_header(h2=[1]), {}, b"", bytes(64)], "cose.header"),
        ([_header(), {4: b"other"}, b"", bytes(64)], "cose.unprotected_header"),
        ([_header(), {}, b"", b""], "cose.signature"),
        ([_header(), {}, b"", bytes(64)], "cose.signature"),
        ([_header(), {}, None, bytes(64)], "decode.malformed"),
        ({"not": "an array"}, "decode.malformed"),
    ],
)
def test_cose_refuses_algorithm_and_header_tricks(message, code):
    with pytest.raises(SecurityError) as refused:
        cose.verify1(cbor.dumps(message), KEY.public_key(), cose.TYPE_EVIDENCE)
    assert refused.value.code == code


@pytest.mark.attack
def test_cose_one_kind_of_message_cannot_pass_as_another():
    result = cose.sign1(KEY, b"x", cose.TYPE_RESULT)
    with pytest.raises(SecurityError, match="expected"):
        cose.verify1(result, KEY.public_key(), cose.TYPE_RELEASE)
    with pytest.raises(SecurityError):
        cose.verify1(result, keys.generate().public_key(), cose.TYPE_RESULT)
    with pytest.raises(SecurityError):
        cose.verify1(result, KEY.public_key(), cose.TYPE_RESULT, external_aad=b"other context")


# --- framing ------------------------------------------------------------------------------------


async def _read(data: bytes, limit: int = wire.MAX_FRAME):
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    reader.feed_eof()
    return await wire.read(reader, limit)


async def test_wire_round_trip():
    assert await _read(wire.pack(Msg.ACK, {"id": 1})) == (Msg.ACK, {"id": 1})


@pytest.mark.parametrize(
    "data",
    [
        b"\x00\x00\x00\x00",
        b"\xff\xff\xff\xff" + b"x" * 10,  # 4 GB: refused before anything is buffered
        b"\x00\x00\x00\x01\x01",
        b"\x00\x00\x00\x03\x82\x18\x63",  # truncated
        b"\x00\x00\x00\x04\x82\x18\x63\xa0",  # unknown message type 99
        b"\x00\x00\x00\x03\x82\xf5\xa0",  # type True, which Python would treat as 1
        b"\x00\x00\x00\x03\x82\x01\x80",  # body is an array
    ],
)
async def test_wire_refuses_bad_frames(data):
    with pytest.raises(DecodeError):
        await _read(data)


def test_need_checks_the_exact_type():
    assert wire.need({"n": 1}, "n", int) == 1
    for body in ({}, {"n": True}, {"n": "1"}, {"n": 1.0}):
        with pytest.raises(DecodeError):
            wire.need(body, "n", int)
    with pytest.raises(DecodeError):
        wire.need({"b": b"xxx"}, "b", bytes, max_len=2)

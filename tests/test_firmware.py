"""Firmware images and release manifests, checked against the upstream MCUboot tool."""

from __future__ import annotations

import subprocess
import sys

import pytest
from hypothesis import given
from hypothesis import strategies as st

from trustmesh import cbor, cose, firmware, keys, release
from trustmesh.errors import SecurityError

KEY = keys.generate()
RELEASE_KEY = keys.generate()
PAYLOAD = b"application code " * 100
IMAGE = firmware.build(PAYLOAD, version="1.2.3+4", security_counter=7, model="TM-ENV-1", key=KEY)


def test_round_trip():
    image = firmware.verify(IMAGE, KEY.public_key(), model="TM-ENV-1", min_counter=7)
    assert (image.version, image.security_counter, image.payload) == ("1.2.3+4", 7, PAYLOAD)


@given(st.integers(0, len(IMAGE) - 1), st.integers(1, 255))
def test_any_changed_byte_is_refused(position, flip):
    data = bytearray(IMAGE)
    data[position] ^= flip
    with pytest.raises(SecurityError):
        firmware.verify(bytes(data), KEY.public_key(), model="TM-ENV-1")


@given(st.binary(max_size=300))
def test_parser_only_raises_security_errors(data):
    for candidate in (data, IMAGE[:32] + data, IMAGE[: len(IMAGE) - 100] + data):
        try:
            firmware.parse(candidate)
        except SecurityError:
            pass


@pytest.mark.attack
@pytest.mark.parametrize("cut", [0, 31, 32, 500, -1])
def test_truncated_image_is_refused(cut):
    with pytest.raises(SecurityError):
        firmware.verify(IMAGE[:cut], KEY.public_key())


@pytest.mark.attack
def test_wrong_signer_model_and_counter_are_refused():
    for arguments, code in (
        ({"key": keys.generate().public_key()}, "firmware.unknown_signer"),
        ({"key": KEY.public_key(), "model": "TM-GATE-1"}, "firmware.wrong_model"),
        ({"key": KEY.public_key(), "min_counter": 8}, "firmware.rollback"),
    ):
        with pytest.raises(SecurityError) as refused:
            firmware.verify(IMAGE, **arguments)
        assert refused.value.code == code


@pytest.mark.attack
def test_security_counter_is_inside_the_signature():
    """Raising the counter of an old, vulnerable image must break its signature."""
    old = firmware.build(PAYLOAD, version="1.0.0", security_counter=1, model="TM-ENV-1", key=KEY)
    counter = old.index(b"\x50\x00\x04\x00") + 4
    forged = old[:counter] + (9).to_bytes(4, "little") + old[counter + 4 :]
    assert firmware.parse(forged)[0].security_counter == 9
    with pytest.raises(SecurityError) as refused:
        firmware.verify(forged, KEY.public_key(), min_counter=9)
    assert refused.value.code == "firmware.hash"


# --- interoperability with imgtool --------------------------------------------------------------


def imgtool(*arguments) -> subprocess.CompletedProcess:
    pytest.importorskip("imgtool")
    command = [sys.executable, "-m", "imgtool.main", *map(str, arguments)]
    return subprocess.run(command, capture_output=True, text=True)


def test_imgtool_accepts_our_image(tmp_path):
    (tmp_path / "image.bin").write_bytes(IMAGE)
    (tmp_path / "key.pem").write_bytes(keys.private_pem(KEY))
    checked = imgtool("verify", "--key", tmp_path / "key.pem", tmp_path / "image.bin")
    assert checked.returncode == 0, checked.stderr
    assert "correctly validated" in checked.stdout
    (tmp_path / "image.bin").write_bytes(IMAGE.replace(b"application", b"Application", 1))
    assert imgtool("verify", "--key", tmp_path / "key.pem", tmp_path / "image.bin").returncode != 0


def test_we_accept_an_image_from_imgtool(tmp_path):
    (tmp_path / "payload.bin").write_bytes(PAYLOAD)
    (tmp_path / "key.pem").write_bytes(keys.private_pem(KEY))
    device_class = firmware.device_class("TM-ENV-1").hex()
    signed = imgtool(
        *("sign", "--key", tmp_path / "key.pem", "--version", "2.0.1", "--security-counter", 5),
        *("--header-size", 32, "--pad-header", "--align", 4, "--slot-size", 0x20000),
        *("--cid", device_class, tmp_path / "payload.bin", tmp_path / "signed.bin"),
    )
    assert signed.returncode == 0, signed.stderr
    image = firmware.verify(
        (tmp_path / "signed.bin").read_bytes(), KEY.public_key(), model="TM-ENV-1", min_counter=5
    )
    assert (image.version, image.security_counter, image.payload) == ("2.0.1", 5, PAYLOAD)


# --- release manifests --------------------------------------------------------------------------


def manifest(image: bytes = IMAGE, model: str = "TM-ENV-1", key=RELEASE_KEY) -> bytes:
    return release.sign(key, firmware.parse(image)[0], model, released_at=1_700_000_000)


def test_manifest_describes_exactly_one_image():
    info = release.verify(manifest(), RELEASE_KEY.public_key())
    assert info.matches(firmware.parse(IMAGE)[0])
    other = firmware.build(PAYLOAD + b"!", version="1.2.3+4", security_counter=7, model="TM-ENV-1", key=KEY)
    assert not info.matches(firmware.parse(other)[0])


@pytest.mark.attack
def test_the_build_key_cannot_sign_a_release():
    """One stolen key is not enough: the image and the manifest need different ones."""
    with pytest.raises(SecurityError):
        release.verify(manifest(key=KEY), RELEASE_KEY.public_key())


@pytest.mark.attack
@pytest.mark.parametrize("change", [{"svn": "7"}, {"svn": True}, {"extra": 1}, {"profile": "other"}])
def test_manifest_with_wrong_fields_is_refused(change):
    fields = cbor.loads(cose.verify1(manifest(), RELEASE_KEY.public_key(), cose.TYPE_RELEASE))
    forged = cose.sign1(RELEASE_KEY, cbor.dumps({**fields, **change}), cose.TYPE_RELEASE)
    with pytest.raises(SecurityError):
        release.verify(forged, RELEASE_KEY.public_key())

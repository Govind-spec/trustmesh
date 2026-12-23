"""DICE derivation and the certificate chain that carries it."""

from __future__ import annotations

import dataclasses
import datetime as dt

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID, ObjectIdentifier
from hypothesis import given
from hypothesis import strategies as st

from trustmesh import dice, keys, pki
from trustmesh.dice import FLAG_DEBUG, FLAG_NOT_SECURE, TcbInfo
from trustmesh.errors import DecodeError, SecurityError
from trustmesh.pki import Assurance

UDS, BOOT = bytes(range(32)), keys.sha256(b"boot loader")
TCB = TcbInfo("TrustMesh Labs", "TM-ENV-1", "1.2.3", 7, keys.sha256(b"firmware"))
CDI0 = dice.cdi_layer0(UDS, BOOT)
DEVICE = dice.device_id_key(CDI0)
ALIAS = dice.alias_key(dice.cdi_layer1(CDI0, TCB))
MAKER = keys.generate()
MAKER_CERT = pki.make_ca("Maker", MAKER)
DEVICE_CERT = pki.endorse_device(MAKER_CERT, MAKER, DEVICE.public_key(), "TM-ENV-1", Assurance.SIMULATED)

GOLDEN = {
    "device": "e1c81efc51e13c4f15009ac17a8e9928724d820e4373882027b55f36e84d3323",
    "alias": "34ba755116b6150d0ce480b31f8d6ed1f2daacd4e236461b8b1145412d3d0b91",
    "tcb": "f7a3e26f4c665703737d3db1926ed96c3f23a5c4f93b6904775149c05917ac79",
}


def der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(Encoding.DER)


def chain(alias_cert, device_cert=DEVICE_CERT, maker=MAKER_CERT):
    return pki.verify_device_chain(der(alias_cert), der(device_cert), maker)


# --- DICE ---------------------------------------------------------------------------------------


def test_derivation_is_deterministic_and_matches_the_golden_vector():
    """The C port in firmware/esp32c3 must produce the same bytes. See docs/protocol.md."""
    assert keys.fingerprint(DEVICE.public_key()).hex() == GOLDEN["device"]
    assert keys.fingerprint(ALIAS.public_key()).hex() == GOLDEN["alias"]
    assert keys.sha256(TCB.encode()).hex() == GOLDEN["tcb"]


@pytest.mark.parametrize(
    "change",
    [
        {"fwid": keys.sha256(b"firmware ")},
        {"svn": 8},
        {"version": "1.2.4"},
        {"model": "TM-ENV-2"},
        {"flags": frozenset({FLAG_DEBUG})},
        {"flags": frozenset({FLAG_NOT_SECURE})},
    ],
)
def test_every_measured_property_changes_the_alias_key(change):
    other = dice.alias_key(dice.cdi_layer1(CDI0, dataclasses.replace(TCB, **change)))
    assert keys.fingerprint(other.public_key()) != keys.fingerprint(ALIAS.public_key())


def test_other_boot_loader_is_another_device():
    other = dice.device_id_key(dice.cdi_layer0(UDS, keys.sha256(b"evil boot loader")))
    assert keys.fingerprint(other.public_key()) != keys.fingerprint(DEVICE.public_key())


text = st.text(st.characters(codec="utf-8", exclude_characters="\0"), max_size=20)


@given(
    st.builds(
        TcbInfo,
        vendor=text,
        model=text,
        version=text,
        svn=st.integers(0, 2**32 - 1),
        fwid=st.binary(min_size=32, max_size=32),
        flags=st.sets(st.sampled_from([FLAG_DEBUG, FLAG_NOT_SECURE])).map(frozenset),
    )
)
def test_tcb_info_round_trip(info):
    assert TcbInfo.decode(info.encode()) == info


@given(st.binary(max_size=160))
def test_tcb_info_decoder_only_raises_decode_errors(data):
    try:
        info = TcbInfo.decode(data)
    except DecodeError:
        return
    assert info.encode() == data


@given(st.integers(0, len(TCB.encode()) - 1), st.integers(1, 255))
def test_tcb_info_never_decodes_to_the_same_value_after_a_change(position, flip):
    data = bytearray(TCB.encode())
    data[position] ^= flip
    try:
        assert TcbInfo.decode(bytes(data)) != TCB
    except DecodeError:
        pass


# --- certificate chain --------------------------------------------------------------------------


def test_valid_chain_tells_who_and_what():
    identity = chain(pki.issue_alias(DEVICE_CERT, DEVICE, ALIAS.public_key(), TCB))
    assert identity.ueid == pki.ueid_for(DEVICE.public_key())
    assert identity.ueid[0] == 0x01  # RFC 9711: type RAND
    assert len(identity.ueid) == 17
    assert identity.tcb == TCB
    assert identity.assurance is Assurance.SIMULATED


def custom_alias(signer=DEVICE, issuer=DEVICE_CERT, **changes) -> x509.Certificate:
    """An Alias certificate with one thing wrong."""
    parts = {
        "constraints": (x509.BasicConstraints(ca=False, path_length=None), True),
        "usage": (pki._usage(sign=True), True),
        "purpose": (x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), True),
        "tcb": (x509.UnrecognizedExtension(ObjectIdentifier(dice.OID_TCB_INFO), TCB.encode()), True),
        **changes,
    }
    now = dt.datetime.now(dt.UTC)
    builder = (
        pki._builder(pki._name("alias"), issuer.subject, ALIAS.public_key(), signer.public_key())
        .not_valid_before(parts.pop("start", now - dt.timedelta(days=1)))
        .not_valid_after(parts.pop("end", now + dt.timedelta(days=1)))
    )
    for extension in parts.values():
        if extension:
            builder = builder.add_extension(extension[0], critical=extension[1])
    return builder.sign(signer, hashes.SHA256())


def test_critical_extended_key_usage_is_understood():
    """mbedTLS always marks this extension as critical. The ESP32 firmware found that out."""
    assert chain(custom_alias()).tcb == TCB


@pytest.mark.attack
@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"constraints": (x509.BasicConstraints(ca=True, path_length=0), True)}, "identity.constraints"),
        ({"usage": (pki._usage(ca=True), True)}, "identity.key_usage"),
        ({"purpose": (x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), True)}, "identity.key_usage"),
        ({"purpose": None}, "identity.extension_missing"),
        ({"tcb": None}, "identity.extension_missing"),
        ({"extra": (x509.UnrecognizedExtension(ObjectIdentifier("1.2.3.4"), b"\x05\x00"), True)}, "identity.critical_extension"),
        ({"tcb": (x509.UnrecognizedExtension(ObjectIdentifier(dice.OID_TCB_INFO), b"\x30\x00"), True)}, "decode.malformed"),
        ({"end": dt.datetime(2025, 6, 1, tzinfo=dt.UTC), "start": dt.datetime(2025, 1, 1, tzinfo=dt.UTC)}, "identity.expired"),
    ],
)  # fmt: skip
def test_alias_certificates_with_one_wrong_property_are_refused(changes, code):
    with pytest.raises(SecurityError) as refused:
        chain(custom_alias(**changes))
    assert refused.value.code == code


@pytest.mark.attack
def test_chains_with_a_wrong_link_are_refused():
    alias = pki.issue_alias(DEVICE_CERT, DEVICE, ALIAS.public_key(), TCB)
    stranger = keys.generate()
    fake_maker = pki.make_ca("Maker", stranger)  # same name, other key
    fake_device = pki.endorse_device(
        fake_maker, stranger, DEVICE.public_key(), "TM-ENV-1", Assurance.HARDWARE
    )
    for bad in (
        lambda: chain(alias, fake_device),
        lambda: chain(custom_alias(signer=stranger)),
        lambda: chain(DEVICE_CERT),  # a DeviceID certificate is not a session identity
        lambda: chain(alias, MAKER_CERT),
    ):
        with pytest.raises(SecurityError):
            bad()


@pytest.mark.attack
def test_device_cannot_boot_as_another_model():
    tcb = dataclasses.replace(TCB, model="TM-GATE-1")
    with pytest.raises(SecurityError) as refused:
        chain(pki.issue_alias(DEVICE_CERT, DEVICE, ALIAS.public_key(), tcb))
    assert refused.value.code == "identity.model_mismatch"


@pytest.mark.attack
def test_only_p256_keys_are_accepted():
    other = ec.generate_private_key(ec.SECP384R1())
    cert = pki.issue_alias(DEVICE_CERT, DEVICE, other.public_key(), TCB)
    with pytest.raises(SecurityError) as refused:
        chain(cert)
    assert refused.value.code == "identity.key_type"

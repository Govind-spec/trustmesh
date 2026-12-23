"""Certificates: who vouches for whom.

* **Manufacturer CA** endorses each DeviceID key once, in the factory.
* **DeviceID key** certifies the Alias key at every boot (see :mod:`trustmesh.dice`).
* **Mesh CA** belongs to the network owner and certifies the gateway. Devices trust nothing else.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from enum import IntEnum

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .dice import OID_TCB_INFO, TcbInfo, _read, _tlv
from .errors import DecodeError, SecurityError
from .keys import PrivateKey, PublicKey, fingerprint, sha256, spki

VENDOR = "TrustMesh Labs"
GATEWAY_NAME = "trustmesh-gateway"
# UUID-based OID (ITU-T X.667): needs no registered enterprise number.
OID_ENDORSEMENT = x509.ObjectIdentifier("2.25.302718345712098364512907764318206914537")
_OID_TCB = x509.ObjectIdentifier(OID_TCB_INFO)

_EPOCH = dt.datetime(2025, 1, 1, tzinfo=dt.UTC)
_NO_EXPIRY = dt.datetime(9999, 12, 31, 23, 59, 59, tzinfo=dt.UTC)  # RFC 5280 4.1.2.5: no clock on device


class Assurance(IntEnum):
    """How far the evidence can be believed. The manufacturer endorses it; the device cannot claim it.

    This axis is separate from the trust score on purpose. A simulator can behave perfectly and still
    prove nothing about hardware.
    """

    SIMULATED = 0  # Python simulator or QEMU: every "hardware" root is a file on a PC
    SOFTWARE = 1  # real microcontroller, but the secrets are in ordinary flash
    HARDWARE = 2  # eFuse-held key, secure boot, flash encryption and rollback fuses all burned

    @property
    def label(self) -> str:
        return ("AL0 simulated", "AL1 device software", "AL2 hardware-rooted")[self]


@dataclass(frozen=True)
class DeviceIdentity:
    """What the certificate chain proves, before any evidence is looked at."""

    ueid: bytes
    device_fingerprint: bytes
    model: str
    assurance: Assurance
    tcb: TcbInfo
    alias_key: PublicKey

    @property
    def id(self) -> str:
        return self.ueid.hex()


def ueid_for(device_key: PublicKey) -> bytes:
    """EAT UEID, type 0x01 with 128 bits. Deriving it from the key makes the name self-certifying."""
    return b"\x01" + sha256(spki(device_key))[:16]


def _name(common_name: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, VENDOR),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )


def _usage(*, sign: bool = False, ca: bool = False) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=sign,
        key_cert_sign=ca,
        crl_sign=ca,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        encipher_only=False,
        decipher_only=False,
    )


def _builder(
    subject: x509.Name, issuer: x509.Name, public: PublicKey, issuer_key: PublicKey
) -> x509.CertificateBuilder:
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key), critical=False)
    )


def make_ca(common_name: str, key: PrivateKey, *, path_length: int = 1) -> x509.Certificate:
    now = dt.datetime.now(dt.UTC)
    name = _name(common_name)
    return (
        _builder(name, name, key.public_key(), key.public_key())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
        .add_extension(_usage(ca=True), critical=True)
        .sign(key, hashes.SHA256())
    )


def endorse_device(
    ca: x509.Certificate, ca_key: PrivateKey, device_key: PublicKey, model: str, assurance: Assurance
) -> x509.Certificate:
    """The factory step. The manufacturer states which model this is and how its secret is protected."""
    endorsement = _tlv(0x30, _tlv(0x02, bytes([assurance])) + _tlv(0x0C, model.encode()))
    return (
        _builder(_name("dev-" + ueid_for(device_key).hex()), ca.subject, device_key, ca_key.public_key())
        .not_valid_before(_EPOCH)
        .not_valid_after(_NO_EXPIRY)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_usage(ca=True), critical=True)
        .add_extension(x509.UnrecognizedExtension(OID_ENDORSEMENT, endorsement), critical=False)
        .sign(ca_key, hashes.SHA256())
    )


def issue_alias(
    device_cert: x509.Certificate, device_key: PrivateKey, alias_key: PublicKey, tcb: TcbInfo
) -> x509.Certificate:
    """The boot layer's step: certify the Alias key together with what was measured."""
    ueid = ueid_for(device_key.public_key())
    return (
        _builder(_name("alias-" + ueid.hex()), device_cert.subject, alias_key, device_key.public_key())
        .not_valid_before(_EPOCH)
        .not_valid_after(_NO_EXPIRY)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_usage(sign=True), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.UnrecognizedExtension(_OID_TCB, tcb.encode()), critical=True)
        .sign(device_key, hashes.SHA256())
    )


def issue_gateway(ca: x509.Certificate, ca_key: PrivateKey, key: PublicKey) -> x509.Certificate:
    now = dt.datetime.now(dt.UTC)
    return (
        _builder(_name(GATEWAY_NAME), ca.subject, key, ca_key.public_key())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=397))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_usage(sign=True), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(GATEWAY_NAME)]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )


def _p256(cert: x509.Certificate) -> PublicKey:
    key = cert.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise SecurityError("identity.key_type", "only P-256 keys are accepted")
    return key


def _check_issued(cert: x509.Certificate, issuer: x509.Certificate) -> None:
    try:
        cert.verify_directly_issued_by(issuer)
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise SecurityError("identity.chain", "certificate is not signed by the expected issuer") from exc
    now = dt.datetime.now(dt.UTC)
    if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
        raise SecurityError("identity.expired", "certificate is outside its validity period")


def _parse_endorsement(value: bytes) -> tuple[Assurance, str]:
    tag, body, rest = _read(value)
    if tag != 0x30 or rest:
        raise DecodeError("endorsement")
    tag, level, body = _read(body)
    if tag != 0x02 or len(level) != 1:
        raise DecodeError("endorsement level")
    tag, model, rest = _read(body)
    if tag != 0x0C or rest:
        raise DecodeError("endorsement model")
    return Assurance(level[0]), model.decode("utf-8")


def verify_device_chain(
    alias_der: bytes, device_der: bytes, manufacturer: x509.Certificate
) -> DeviceIdentity:
    """Check Alias <- DeviceID <- Manufacturer and return what the chain proves.

    OpenSSL already checked the chain during the TLS handshake. It is checked again here because this
    layer also understands the DICE extensions, and because the two must agree on the same leaf.
    """
    try:
        alias = x509.load_der_x509_certificate(alias_der)
        device = x509.load_der_x509_certificate(device_der)
        _check_issued(device, manufacturer)
        _check_issued(alias, device)
        alias_ext, device_ext = alias.extensions, device.extensions
        # A critical extension must be understood, and here "understood" means "checked just below".
        common = {x509.BasicConstraints.oid, x509.KeyUsage.oid}
        for extensions, understood in (
            (device_ext, common),
            (alias_ext, common | {_OID_TCB, x509.ExtendedKeyUsage.oid}),
        ):
            if any(ext.critical and ext.oid not in understood for ext in extensions):
                raise SecurityError("identity.critical_extension", "unknown critical extension")
        constraints = device_ext.get_extension_for_class(x509.BasicConstraints).value
        if not constraints.ca or constraints.path_length != 0:
            raise SecurityError(
                "identity.constraints", "DeviceID certificate must be a CA with path length 0"
            )
        if alias_ext.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise SecurityError("identity.constraints", "Alias certificate must not be a CA")
        purposes = alias_ext.get_extension_for_class(x509.ExtendedKeyUsage).value
        if (
            not device_ext.get_extension_for_class(x509.KeyUsage).value.key_cert_sign
            or not alias_ext.get_extension_for_class(x509.KeyUsage).value.digital_signature
            or ExtendedKeyUsageOID.CLIENT_AUTH not in purposes
        ):
            raise SecurityError("identity.key_usage", "a certificate is used outside its stated purpose")
        tcb = TcbInfo.decode(alias_ext.get_extension_for_oid(_OID_TCB).value.value)
        assurance, model = _parse_endorsement(device_ext.get_extension_for_oid(OID_ENDORSEMENT).value.value)
    except x509.ExtensionNotFound as exc:
        raise SecurityError("identity.extension_missing", str(exc)) from exc
    except (ValueError, x509.DuplicateExtension) as exc:
        raise SecurityError("identity.malformed", str(exc)) from exc
    if tcb.model != model:
        raise SecurityError("identity.model_mismatch", f"endorsed as {model}, booted as {tcb.model}")
    device_key = _p256(device)
    return DeviceIdentity(
        ueid=ueid_for(device_key),
        device_fingerprint=fingerprint(device_key),
        model=model,
        assurance=assurance,
        tcb=tcb,
        alias_key=_p256(alias),
    )

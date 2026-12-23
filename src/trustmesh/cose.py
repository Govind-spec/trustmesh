"""COSE_Sign1 (RFC 9052) with ES256. Only the message layout lives here; OpenSSL does the signing."""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from . import cbor
from .errors import DecodeError, SecurityError
from .keys import PrivateKey, PublicKey, fingerprint

HDR_ALG, HDR_CONTENT_TYPE, HDR_KID = 1, 3, 4
ALG_ES256 = -7

TYPE_EVIDENCE = "application/eat+cwt"
TYPE_RESULT = "application/ear+cwt"
TYPE_RELEASE = "application/vnd.trustmesh.release+cbor"
TYPE_CHECKPOINT = "application/vnd.trustmesh.audit-checkpoint+cbor"


def _to_be_signed(protected: bytes, payload: bytes, external_aad: bytes) -> bytes:
    return cbor.dumps(["Signature1", protected, external_aad, payload])


def sign1(key: PrivateKey, payload: bytes, content_type: str, *, external_aad: bytes = b"") -> bytes:
    """Return an untagged COSE_Sign1. The content type is protected, so one kind of message can never
    be replayed as another even if the same key ever signed both."""
    protected = cbor.dumps(
        {HDR_ALG: ALG_ES256, HDR_CONTENT_TYPE: content_type, HDR_KID: fingerprint(key.public_key())[:16]}
    )
    der = key.sign(_to_be_signed(protected, payload, external_aad), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return cbor.dumps([protected, {}, payload, r.to_bytes(32, "big") + s.to_bytes(32, "big")])


def verify1(message: bytes, key: PublicKey, content_type: str, *, external_aad: bytes = b"") -> bytes:
    """Verify and return the payload. Raises :class:`SecurityError` for anything unexpected."""
    parts = cbor.loads(message)
    if not isinstance(parts, list) or len(parts) != 4:
        raise DecodeError("not a COSE_Sign1")
    protected, unprotected, payload, signature = parts
    if not (isinstance(protected, bytes) and isinstance(payload, bytes) and isinstance(signature, bytes)):
        raise DecodeError("COSE_Sign1 field types")
    if unprotected != {}:
        raise SecurityError("cose.unprotected_header", "unauthenticated headers are not accepted")
    header = cbor.loads_map(protected)
    if set(header) != {HDR_ALG, HDR_CONTENT_TYPE, HDR_KID}:
        raise SecurityError("cose.header", "unexpected protected headers")
    if header[HDR_ALG] != ALG_ES256:
        raise SecurityError("cose.algorithm", "only ES256 is accepted")
    if header[HDR_CONTENT_TYPE] != content_type:
        raise SecurityError("cose.content_type", f"expected {content_type}")
    if len(signature) != 64:
        raise SecurityError("cose.signature", "wrong signature length")
    der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    try:
        key.verify(der, _to_be_signed(protected, payload, external_aad), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise SecurityError("cose.signature", "signature does not verify") from exc
    return payload

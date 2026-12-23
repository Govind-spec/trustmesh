"""Signed release manifests: the verifier's reference values.

An image signature proves who built an image. It does not say that the image is still wanted. The
release manifest is a second, independent signature by the release authority that says "this exact
hash is a current release for this model". One stolen build key is therefore not enough to get
malicious firmware attested as good.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

from . import cbor, cose
from .errors import DecodeError, SecurityError
from .firmware import Image
from .keys import PrivateKey, PublicKey

PROFILE = "tag:trustmesh.example,2026:release/v1"
_FIELDS = {
    "profile": str,
    "model": str,
    "version": str,
    "svn": int,
    "fwid": bytes,
    "size": int,
    "released_at": int,
    "notes": str,
}


@dataclass(frozen=True)
class Release:
    model: str
    version: str
    svn: int
    fwid: bytes
    size: int
    released_at: int
    notes: str = ""

    def matches(self, image: Image) -> bool:
        return (self.fwid, self.version, self.svn, self.size) == (
            image.digest,
            image.version,
            image.security_counter,
            len(image.raw),
        )


def sign(key: PrivateKey, image: Image, model: str, *, released_at: int, notes: str = "") -> bytes:
    release = Release(
        model, image.version, image.security_counter, image.digest, len(image.raw), released_at, notes
    )
    return cose.sign1(key, cbor.dumps({"profile": PROFILE, **asdict(release)}), cose.TYPE_RELEASE)


def verify(manifest: bytes, key: PublicKey) -> Release:
    fields = cbor.loads_map(cose.verify1(manifest, key, cose.TYPE_RELEASE))
    if set(fields) != set(_FIELDS) or any(type(fields[k]) is not t for k, t in _FIELDS.items()):
        raise DecodeError("release manifest fields")
    if fields.pop("profile") != PROFILE:
        raise SecurityError("release.profile", "unknown release profile")
    return Release(**fields)

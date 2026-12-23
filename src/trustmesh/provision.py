"""Keys and trust anchors: the factory, the release process and one deployment on disk.

In a real product these are three organisations on three machines. The directory layout keeps them
apart, and :meth:`Deployment.gateway_view` shows what the gateway gets: public anchors and its own keys.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from . import firmware, keys, pki, release
from .keys import PrivateKey
from .pki import Assurance


@dataclass(frozen=True)
class SignedRelease:
    image: bytes
    manifest: bytes

    @cached_property
    def info(self) -> firmware.Image:
        return firmware.parse(self.image)[0]


def firmware_payload(app: str, version: str, size: int = 24_000, **extra) -> bytes:
    """A stand-in for a compiled application: a JSON header, then filler that depends on the version."""
    header = json.dumps({"app": app, "version": version, **extra}, sort_keys=True).encode() + b"\0"
    filler = b"".join(keys.sha256(header, i.to_bytes(4, "big")) for i in range(size // 32))
    return header + filler


def read_payload(payload: bytes) -> dict:
    return json.loads(payload.partition(b"\0")[0])


class Deployment:
    """All key material of one installation. ``create`` makes a new one, ``load`` opens it."""

    def __init__(self, root: Path):
        self.root = root

    # who holds what
    manufacturer_key_file = property(lambda self: self.root / "manufacturer" / "ca.key")
    manufacturer_cert_file = property(lambda self: self.root / "trust" / "manufacturer-ca.crt")
    firmware_key_file = property(lambda self: self.root / "build-server" / "firmware.key")
    firmware_pub_file = property(lambda self: self.root / "trust" / "firmware.pub")
    release_key_file = property(lambda self: self.root / "release-authority" / "release.key")
    release_pub_file = property(lambda self: self.root / "trust" / "release.pub")
    mesh_key_file = property(lambda self: self.root / "network-owner" / "mesh-ca.key")
    mesh_cert_file = property(lambda self: self.root / "trust" / "mesh-ca.crt")
    gateway_key_file = property(lambda self: self.root / "gateway" / "tls.key")
    gateway_cert_file = property(lambda self: self.root / "gateway" / "tls.crt")
    verifier_key_file = property(lambda self: self.root / "gateway" / "verifier.key")
    audit_key_file = property(lambda self: self.root / "gateway" / "audit.key")
    audit_pub_file = property(lambda self: self.root / "trust" / "audit.pub")
    operator_file = property(lambda self: self.root / "gateway" / "operator.json")
    database_file = property(lambda self: self.root / "gateway" / "state.db")

    @classmethod
    def create(cls, root: Path) -> Deployment:
        self = cls(root)
        if self.gateway_key_file.exists():
            raise FileExistsError(f"{root} already holds a deployment")
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        (self.root / "trust").mkdir(exist_ok=True)

        manufacturer, mesh, gateway = keys.generate(), keys.generate(), keys.generate()
        manufacturer_ca = pki.make_ca("TrustMesh Manufacturer CA", manufacturer)
        mesh_ca = pki.make_ca("TrustMesh Mesh CA", mesh, path_length=0)
        gateway_cert = pki.issue_gateway(mesh_ca, mesh, gateway.public_key())

        keys.write_secret(self.manufacturer_key_file, keys.private_pem(manufacturer))
        keys.write_secret(self.mesh_key_file, keys.private_pem(mesh))
        keys.write_secret(self.gateway_key_file, keys.private_pem(gateway))
        for cert, path in (
            (manufacturer_ca, self.manufacturer_cert_file),
            (mesh_ca, self.mesh_cert_file),
            (gateway_cert, self.gateway_cert_file),
        ):
            path.write_bytes(cert.public_bytes(Encoding.PEM))
        for private, public in (
            (self.firmware_key_file, self.firmware_pub_file),
            (self.release_key_file, self.release_pub_file),
            (self.audit_key_file, self.audit_pub_file),
        ):
            key = keys.generate()
            keys.write_secret(private, keys.private_pem(key))
            public.write_bytes(keys.public_pem(key.public_key()))
        keys.write_secret(self.verifier_key_file, keys.private_pem(keys.generate()))
        return self

    @classmethod
    def load(cls, root: Path) -> Deployment:
        self = cls(root)
        if not self.gateway_key_file.exists():
            raise FileNotFoundError(f"{root} holds no deployment. Run: trustmesh init")
        return self

    @cached_property
    def manufacturer_cert(self) -> x509.Certificate:
        return x509.load_pem_x509_certificate(self.manufacturer_cert_file.read_bytes())

    @cached_property
    def _manufacturer_key(self) -> PrivateKey:
        return keys.load_private(self.manufacturer_key_file)

    def endorse(self, device_key: keys.PublicKey, model: str, assurance: Assurance) -> bytes:
        """Factory step: certify a DeviceID key. Returns the certificate in DER."""
        cert = pki.endorse_device(
            self.manufacturer_cert, self._manufacturer_key, device_key, model, assurance
        )
        return cert.public_bytes(Encoding.DER)

    def build_release(
        self,
        model: str,
        app: str,
        version: str,
        svn: int,
        *,
        notes: str = "",
        released_at: int | None = None,
        payload: bytes | None = None,
    ) -> SignedRelease:
        """Release step: the build server signs the image, then the release authority signs the manifest."""
        image = firmware.build(
            payload or firmware_payload(app, version),
            version=version,
            security_counter=svn,
            model=model,
            key=keys.load_private(self.firmware_key_file),
        )
        manifest = release.sign(
            keys.load_private(self.release_key_file),
            firmware.parse(image)[0],
            model,
            released_at=int(time.time()) if released_at is None else released_at,
            notes=notes,
        )
        return SignedRelease(image, manifest)

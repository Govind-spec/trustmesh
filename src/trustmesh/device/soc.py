"""A simulated microcontroller with fuses, flash, a boot ROM and DICE.

What the simulation gets right: the *order* and *ownership* of secrets. The application receives an
Alias key and never sees the UDS, exactly as on real DICE hardware. What it cannot get right: the UDS
here is a Python attribute, so anyone with access to the PC can read it. That is why every simulated
device is endorsed as ``AL0 simulated`` and can never claim more.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from .. import dice, firmware, keys, pki, release
from ..dice import FLAG_DEBUG, FLAG_NOT_SECURE, TcbInfo
from ..errors import SecurityError
from ..evidence import BootConfig, continuity_genesis
from ..pki import Assurance
from ..provision import Deployment

BOOTLOADER = b"TrustMesh simulated boot loader v1"


@dataclass
class Fuses:
    """One-time-programmable memory. Bits go from 0 to 1 and never back."""

    uds: bytes
    secure_boot: bool = True
    debug_disabled: bool = True
    flash_encryption: bool = True
    rollback_counter: int = 0


@dataclass(frozen=True)
class Booted:
    """What the boot layer hands to the application. Nothing here can recover the UDS."""

    alias_key: keys.PrivateKey
    alias_cert: bytes
    device_cert: bytes
    ueid: bytes
    fwid: bytes
    version: str
    payload: bytes
    config: BootConfig
    debug_disabled: bool
    boot_count: int
    boot_seed: bytes


@dataclass
class SimulatedSoC:
    model: str
    fuses: Fuses
    flash: bytes
    device_cert: bytes
    firmware_key: keys.PublicKey
    release_key: keys.PublicKey
    boot_count: int = 0
    continuity: bytes = bytes(32)
    bootloader: bytes = BOOTLOADER
    glitched: bool = False  # an attacker with physical access skips the secure boot check
    path: Path | None = field(default=None, repr=False)

    # --- factory -----------------------------------------------------------------------------

    @classmethod
    def manufacture(cls, deployment: Deployment, model: str, image: bytes, **fuses) -> SimulatedSoC:
        """Make one chip: burn a random UDS, derive the DeviceID and have the manufacturer endorse it."""
        soc_fuses = Fuses(uds=os.urandom(32), **fuses)
        device_key = dice.device_id_key(dice.cdi_layer0(soc_fuses.uds, keys.sha256(BOOTLOADER)))
        return cls(
            model=model,
            fuses=soc_fuses,
            flash=image,
            device_cert=deployment.endorse(device_key.public_key(), model, Assurance.SIMULATED),
            firmware_key=keys.load_public(deployment.firmware_pub_file),
            release_key=keys.load_public(deployment.release_pub_file),
        )

    # --- boot --------------------------------------------------------------------------------

    def boot(self) -> Booted:
        """Boot ROM and boot layer: check, measure, derive, certify, then forget the secrets."""
        if self.fuses.secure_boot and not self.glitched:
            image = firmware.verify(
                self.flash, self.firmware_key, model=self.model, min_counter=self.fuses.rollback_counter
            )
        else:
            image = firmware.parse(self.flash)[0]
        flags = set()
        if not self.fuses.secure_boot:
            flags.add(FLAG_NOT_SECURE)
        if not self.fuses.debug_disabled:
            flags.add(FLAG_DEBUG)
        tcb = TcbInfo(
            vendor=pki.VENDOR,
            model=self.model,
            version=image.version,
            svn=image.security_counter,
            fwid=image.digest,  # measured by immutable code; the application cannot influence it
            flags=frozenset(flags),
        )
        cdi0 = dice.cdi_layer0(self.fuses.uds, keys.sha256(self.bootloader))
        device_key = dice.device_id_key(cdi0)
        alias_key = dice.alias_key(dice.cdi_layer1(cdi0, tcb))
        alias_cert = pki.issue_alias(
            x509.load_der_x509_certificate(self.device_cert), device_key, alias_key.public_key(), tcb
        )
        self.boot_count += 1
        self.save()
        return Booted(
            alias_key=alias_key,
            alias_cert=alias_cert.public_bytes(Encoding.DER),
            device_cert=self.device_cert,
            ueid=pki.ueid_for(device_key.public_key()),
            fwid=image.digest,
            version=image.version,
            payload=image.payload,
            config=BootConfig(
                self.fuses.secure_boot, self.fuses.flash_encryption, self.fuses.rollback_counter
            ),
            debug_disabled=self.fuses.debug_disabled,
            boot_count=self.boot_count,
            boot_seed=os.urandom(32),
        )

    # --- update ------------------------------------------------------------------------------

    def install(self, image_bytes: bytes, manifest: bytes) -> firmware.Image:
        """Check a downloaded update completely before one byte of it reaches the boot slot."""
        info = release.verify(manifest, self.release_key)
        if info.model != self.model:
            raise SecurityError("firmware.wrong_model", "release is for another model")
        minimum = self.fuses.rollback_counter
        image = firmware.verify(image_bytes, self.firmware_key, model=self.model, min_counter=minimum)
        if not info.matches(image):
            raise SecurityError("release.mismatch", "image differs from its manifest")
        self.flash = image_bytes
        self.save()
        return image

    def confirm(self) -> None:
        """Burn the rollback fuse, but only after the new firmware has proved that it works."""
        counter = firmware.parse(self.flash)[0].security_counter
        if counter > self.fuses.rollback_counter:
            self.fuses.rollback_counter = counter
            self.save()

    def enroll_with(self, token: bytes) -> None:
        self.continuity = continuity_genesis(token)
        self.save()

    # --- persistence, for `trustmesh device` ---------------------------------------------------

    def save(self) -> None:
        if self.path is None:
            return
        state = {
            "model": self.model,
            "uds": self.fuses.uds.hex(),
            "secure_boot": self.fuses.secure_boot,
            "debug_disabled": self.fuses.debug_disabled,
            "flash_encryption": self.fuses.flash_encryption,
            "rollback_counter": self.fuses.rollback_counter,
            "flash": self.flash.hex(),
            "device_cert": self.device_cert.hex(),
            "boot_count": self.boot_count,
            "continuity": self.continuity.hex(),
        }
        keys.write_secret(self.path, json.dumps(state).encode())

    @classmethod
    def load(cls, deployment: Deployment, path: Path) -> SimulatedSoC:
        state = json.loads(path.read_text())
        return cls(
            model=state["model"],
            fuses=Fuses(
                uds=bytes.fromhex(state["uds"]),
                secure_boot=state["secure_boot"],
                debug_disabled=state["debug_disabled"],
                flash_encryption=state["flash_encryption"],
                rollback_counter=state["rollback_counter"],
            ),
            flash=bytes.fromhex(state["flash"]),
            device_cert=bytes.fromhex(state["device_cert"]),
            firmware_key=keys.load_public(deployment.firmware_pub_file),
            release_key=keys.load_public(deployment.release_pub_file),
            boot_count=state["boot_count"],
            continuity=bytes.fromhex(state["continuity"]),
            path=path,
        )

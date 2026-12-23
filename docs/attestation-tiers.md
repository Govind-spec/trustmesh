# Assurance levels: simulated or genuine attestation

An attestation is only worth as much as the thing that protects the device's secret. TrustMesh makes this
visible instead of hiding it.

| | AL0 Simulated | AL1 Software | AL2 Hardware |
|---|---|---|---|
| Runs on | Python simulator, or QEMU | ESP32-C3 development board | ESP32-C3 with burned eFuses |
| Device secret (UDS) | A file on a PC | Ordinary flash | eFuse key that software cannot read |
| First code that is checked | None | None | Secure Boot v2, checked by the boot ROM |
| Flash content | Readable | Readable | Encrypted |
| Stops attackers on the network and copies without the secret | Yes | Yes | Yes |
| Notices firmware that was changed by mistake or by a simple attacker | Yes | Yes | It does not start |
| Stops an attacker who gets own code installed on the chip | No | **No**: that code can read the secret and lie | Yes: Secure Boot refuses it |
| Stops someone with the device in hand | No | **No** | Yes, except laboratory attacks |
| Best trust score | 90 | 94 | 100 |
| Tested in this repository | Yes | Build only | Code paths in QEMU only |

## Who decides the level

The **manufacturer**, in the DeviceID certificate. A device cannot state or change its own level, and the
gateway shows it next to every device. A policy can ask for it:

```toml
[actions."lock.unlock"]
min_score = 85
min_assurance = 2    # only hardware-rooted devices may open doors
```

The demo policy uses 0, because otherwise no simulated device could open a door.

`trustmesh esp32 --assurance hardware` refuses to certify a chip until it has seen the chip's eFuse
summary and all required fuses are set. That summary is a file, so this protects an honest factory from
mistakes. It does not protect against a dishonest one.

## QEMU is AL0

The emulator runs the real firmware, the real second-stage bootloader and Espressif's emulation of the
security peripherals. It shows that the code works: Secure Boot refuses changed images, the flash is
encrypted, the secret is used through the HMAC peripheral. But the "fuses" are a file on a PC that anybody
can copy. One of the firmware tests does exactly that, and the continuity chain catches the copy.

## What AL2 does not promise

DICE was designed for chips whose **boot ROM** runs the first layer and then locks the secret away until the
next reset. The ESP32-C3 has no DICE in ROM and no such lock. TrustMesh therefore implements the layer in
the firmware:

| Ideal DICE | TrustMesh on the ESP32-C3 |
|---|---|
| The ROM derives CDI_0 | The application's start code derives it |
| The secret is locked after use | The HMAC peripheral stays usable until reset |
| Malicious firmware cannot reach the secret | Malicious firmware *could*, but Secure Boot does not let it run |

So at AL2 the chain is: boot ROM → Secure Boot v2 → signed bootloader → signed application with the DICE
layer. **The guarantee rests on Secure Boot.** DICE adds proof of *which* signed version runs. An attacker
who gets past Secure Boot can compute any key of that device.

This is a fair design for the chip, and weaker than a chip with DICE in ROM or a separate secure element.

Two more limits:

- An exploit in the running application can use the HMAC peripheral to compute the DeviceID key. After such
  an incident, treat the device identity as lost: revoke it.
- Espressif's advisory AR2023-007 describes a laboratory attack on the ESP32-C3 that bypasses Secure Boot
  and flash encryption, without a fix. See the [threat model](threat-model.md#not-defended).

## What the simulator does model

The simulated chip has fuses, flash, a boot layer that measures and derives, a rollback counter and a debug
flag. Attack scenarios change these the way an attacker would: they rewrite flash, "glitch" secure boot or
copy all secrets. The verifier sees only what arrives over the network, so detection is not faked. What *is*
simulated is the claim that the application cannot read the secrets: in Python that is a rule of the code,
not a wall in silicon.

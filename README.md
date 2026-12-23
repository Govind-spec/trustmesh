# TrustMesh

**A zero-trust security platform for IoT devices.** A device joins the network only after it proves who
it is, which firmware it runs and what it is allowed to do. It has to prove this again every 45 seconds.

![Dashboard: eight trusted devices, two quarantined ones and five refused connections](docs/images/dashboard-dark.png)

The whole system runs on one computer, without hardware. The same protocol is also implemented in C for
the ESP32-C3, an affordable Wi-Fi microcontroller.

| | |
|---|---|
| **Identity** | Every chip derives its own keys with DICE. The manufacturer certifies it once |
| **Attestation** | Challenge and response, signed with a key that exists only while that exact firmware runs |
| **Firmware** | MCUboot image format, two independent signatures, downgrade protection |
| **Decision** | An explainable trust score, and a policy that denies everything it does not grant |
| **Response** | Automatic quarantine, live revocation, recovery by signed update |
| **Proof** | 17 scenarios, 495 automated tests, and tests that remove defences to show that they matter |

## Try it

You need Python 3.11 or newer.

```bash
python3 -m venv .venv
```

```bash
.venv/bin/pip install -e ".[dev]"
```

```bash
.venv/bin/trustmesh lab
```

Open the dashboard link that the last command prints. Eight simulated devices are online, and the
**Attack lab** on the right runs attacks against them over real TLS connections. The lab needs no login,
because it is a throwaway demo on your own computer. A real gateway does.

Prefer the terminal? This runs all 17 scenarios in a few seconds:

```bash
.venv/bin/trustmesh demo
```

On Windows, write `.venv\Scripts\` instead of `.venv/bin/`. TrustMesh was tested on macOS; the CI workflow
is set up for Linux.

## How it works

```mermaid
flowchart TB
  subgraph factory["Before deployment"]
    direction LR
    M["Manufacturer<br/>certifies each chip"]
    B["Build server<br/>signs the image"]
    R["Release authority<br/>signs the reference hash"]
  end
  subgraph device["Device (attester)"]
    direction LR
    D["DICE boot<br/>measures firmware, derives keys"] --> A["Application"]
  end
  subgraph gw["Gateway"]
    direction LR
    T["Mutual TLS 1.3"] --> V["Verifier<br/>appraises evidence"]
    V -->|"signed result"| P["Policy engine<br/>score, state, role"]
  end
  factory -->|"certificate and signed image"| device
  factory -->|"reference values"| gw
  device <-->|"challenge, evidence, telemetry, commands"| gw
  gw --> UI["Dashboard and signed audit log"]
```

1. At boot, the device measures its firmware and derives a fresh key from the measurement. Changing one
   byte of firmware changes the key and the certificate.
2. It connects with TLS 1.3, using that key as its client key.
3. The gateway sends a random challenge. The device answers with evidence signed by the same key.
4. The verifier compares the certified measurement with the signed releases and issues a signed result.
5. The policy engine turns the result, the device's behaviour and the age of the result into a score and a
   state. Every message is checked against that state and the device's role.

[Architecture](docs/architecture.md) has the full diagrams, and [Protocol](docs/protocol.md) the exact
bytes.

## Results

Measured on an Apple M4 over loopback with simulated devices. [Full tables and method](docs/results.md).

| | |
|---|---|
| Attack runs stopped | 320 of 320 (16 attacks, 20 runs each) |
| False alarms | 0 in 780 attestations of genuine devices |
| Boot, connect, enroll and attest | 16 ms median |
| Judge one piece of evidence | 0.3 ms median |
| 200 devices joining at once | all trusted after 3.2 s |
| Automated tests | 495, plus 4 that run the ESP32 firmware in QEMU. 91 % code coverage |

These are the attacks the project was designed against. The numbers show that the defences work as
designed. They are not a detection rate for unknown attacks.

## Simulated or genuine?

A simulator can follow the protocol perfectly and still prove nothing about hardware. TrustMesh treats that
as a separate question from the trust score. The **manufacturer** states the assurance level in the
device certificate, so a device cannot claim it for itself.

| Level | Where the device secret is | What an attestation proves | Best score |
|---|---|---|---:|
| **AL0 Simulated** | A file on a PC (Python simulator or QEMU) | The protocol works. Nothing about hardware | 90 |
| **AL1 Software** | Ordinary flash of a real chip | Protection against network attackers. Whoever runs code on the chip can read the secret and lie | 94 |
| **AL2 Hardware** | eFuses, behind Secure Boot and flash encryption | Only signed firmware runs, and the secret cannot be read out without laboratory equipment | 100 |

**What was tested:** the simulator, and the ESP32-C3 firmware in Espressif's QEMU emulator, including its
Secure Boot and flash encryption code paths. **What was not:** a physical ESP32. The board build compiles,
but nobody has run it on a chip yet. [Assurance levels](docs/attestation-tiers.md) explains what each level
can and cannot promise.

## What is original here

TrustMesh implements published standards and does not invent cryptography. Three design ideas are its own:

- **A continuity chain** detects cloned devices, even when the attacker copied every key. Each attestation
  extends a hash chain that both sides store. Two copies cannot both extend it.
- **Trust and assurance are two axes.** Posture, reputation and freshness are multiplied, so a strength
  cannot hide a weakness. How far the evidence itself can be believed stays separate.
- **One key does three jobs.** The key that DICE binds to the firmware is also the TLS key and the evidence
  key, so evidence cannot be borrowed from a healthy device.

[Standards and related work](docs/standards.md) compares the design with Veraison, MCUboot, DICE and
ESP32 Secure Boot.

## Documentation

| Read this | To learn |
|---|---|
| [Setup](docs/setup.md) | Install, run each role separately, run the tests, run the firmware in QEMU |
| [Demo script](docs/demo.md) | A five-minute presentation |
| [Architecture](docs/architecture.md) | Components, trust boundaries, keys, states, score |
| [Protocol](docs/protocol.md) | Key derivation, messages, claims |
| [Threat model](docs/threat-model.md) | What is defended, by what, tested where, and what is not |
| [Assurance levels](docs/attestation-tiers.md) | Simulated versus hardware-backed attestation |
| [Hardware](docs/hardware.md) | Shopping list, board setup, eFuses |
| [Standards](docs/standards.md) | Sources, comparison, differences |
| [Results](docs/results.md) | Measurements |
| [Security policy](SECURITY.md) and [Contributing](CONTRIBUTING.md) | Reporting problems, making changes |

## Repository

```text
src/trustmesh/            core: DICE, PKI, COSE, firmware, evidence, verifier, trust, policy, storage
src/trustmesh/gateway/    TLS server, policy enforcement, dashboard API and web page
src/trustmesh/device/     simulated chip (fuses, flash, boot chain) and device agent
src/trustmesh/sim/        lab and the 17 scenarios
firmware/esp32c3/         the device in C for ESP-IDF v5.5
tests/                    unit, property, protocol, scenario, ablation and firmware tests
tools/                    benchmark and QEMU runner
```

## Limits

This is a student portfolio project, not a product. It has had no independent security review.
[The threat model](docs/threat-model.md#not-defended) lists what it does not defend against.

MIT licence, see [LICENSE](LICENSE).

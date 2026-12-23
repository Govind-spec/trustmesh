# Architecture

TrustMesh follows the roles of the IETF's Remote Attestation Procedures (RATS, RFC 9334).

| RATS role | In TrustMesh | Code |
|---|---|---|
| Endorser | Manufacturer: certifies each chip and its assurance level | `provision.py`, `pki.py` |
| Reference value provider | Release authority: signs which firmware hashes are current | `release.py` |
| Attester | Device: measures itself and signs evidence | `device/`, `firmware/esp32c3/` |
| Verifier | Judges evidence and signs the result | `verifier.py`, `ear.py` |
| Relying party | Gateway: acts on results and enforces policy | `gateway/`, `policy.py`, `trust.py` |

The verifier and the gateway share a process here. The boundary between them is still real: the verifier
signs its result, and the gateway checks the signature before it grants anything.

## Trust boundaries

```mermaid
flowchart TB
  subgraph Z1["Offline: manufacturer, build server, release authority"]
    MCA["Manufacturer CA key"]
    FK["Firmware signing key"]
    RK["Release signing key"]
  end
  subgraph Z2["Device"]
    direction TB
    BL["Boot layer: sees the device secret,<br/>erases it before the application starts"]
    APP["Application: sees only the Alias key"]
    BL --> APP
  end
  subgraph Z3["Untrusted network"]
    ATT(["Attacker can read, change,<br/>drop, replay and inject"])
  end
  subgraph Z4["Gateway"]
    TLS["TLS terminator<br/>and frame parser"]
    VER["Verifier"]
    PEP["Policy enforcement"]
    DB[("Registry, releases,<br/>audit log")]
    TLS --> VER --> PEP
    PEP --- DB
  end
  subgraph Z5["Operator"]
    WEB["Browser"]
  end
  APP <--> ATT <--> TLS
  PEP <-->|"login, same-origin,<br/>strict CSP"| WEB
  Z1 -.->|"public keys and signatures only"| Z4
```

The boundary inside the device is as strong as its hardware: see [Assurance levels](attestation-tiers.md).

The gateway holds **no** private key that can vouch for a device or for firmware. An attacker who takes
over the gateway can misuse the network it controls, but cannot make a fake device or a fake release that
another gateway would accept.

## Joining the network

```mermaid
sequenceDiagram
  autonumber
  participant O as Operator
  participant D as Device
  participant G as Gateway
  participant V as Verifier
  O->>G: Enroll "lobby" as temperature-sensor
  G-->>O: One-time token (15 minutes)
  O->>D: Token
  Note over D: Boot: measure firmware, derive Alias key,<br/>issue Alias certificate
  D->>G: TLS 1.3 handshake with the Alias key
  Note over G: Chain ends at the manufacturer?<br/>TLS stops here if not
  D->>G: HELLO (DeviceID certificate, token)
  Note over G: Token valid and unused?<br/>It sets name and role. State: pending
  loop Every 45 seconds, or on demand
    G->>D: CHALLENGE (32-byte nonce, session)
    D->>G: EVIDENCE (signed claims)
    G->>V: Evidence, certified hash, reference values
    V-->>G: Signed result
    Note over G: Score and state
    G->>D: RESULT
    D->>G: RESULT_ACK (continuity chain advanced)
  end
  D->>G: TELEMETRY
  G-->>D: ACK, or refused with a reason
```

## Keys

```mermaid
flowchart LR
  UDS["Device secret (UDS)<br/>unique per chip"] -->|"HMAC with<br/>bootloader hash"| C0["CDI_0"]
  C0 --> DID["DeviceID key<br/>certified by the manufacturer"]
  C0 -->|"HMAC with hash of TcbInfo<br/>(firmware hash, version, flags)"| C1["CDI_1"]
  C1 --> AK["Alias key<br/>certified by DeviceID at every boot"]
  AK --> U1["TLS client key"]
  AK --> U2["Evidence signature"]
  AK --> U3["Identity of this firmware<br/>on this chip"]
```

| Key | Held by | Signs |
|---|---|---|
| Manufacturer CA | Factory | DeviceID certificates with the assurance level |
| Firmware key | Build server | MCUboot images |
| Release key | Release authority | Release manifests: the reference values |
| Mesh CA | Network owner | The gateway's TLS certificate |
| Gateway TLS key | Gateway | TLS handshakes |
| Verifier key | Gateway | Attestation results |
| Audit key | Gateway | Audit log checkpoints |
| DeviceID and Alias | Device | Alias certificate; TLS and evidence |

Two signatures protect firmware on purpose. The build key says *who built it*, and the release key says
*it is current*. One stolen key is not enough. `trustmesh init` puts all of them into one folder, separated
by owner, because this is a demo. In real use they belong on different machines.

## States

```mermaid
stateDiagram-v2
  [*] --> Pending: enrolled
  Pending --> Trusted: good evidence, score 75 or more
  Pending --> Restricted: weak evidence
  Pending --> Quarantined: failed evidence
  Trusted --> Restricted: score below 75, or a warning
  Restricted --> Trusted: score 78 or more
  Trusted --> Quarantined: failed check, or score below 50
  Restricted --> Quarantined: failed check, or score below 50
  Quarantined --> Trusted: update fixed it, or the operator released it and it attested again
  Trusted --> Revoked: operator
  Restricted --> Revoked: operator
  Quarantined --> Revoked: operator
  Revoked --> [*]
```

| State | May report | May command or be commanded | May attest and update |
|---|:-:|:-:|:-:|
| Pending | – | – | yes |
| Trusted | yes | if the role allows it | yes |
| Restricted | yes | – | yes |
| Quarantined | – | – | yes |
| Revoked | – | – | – (connection refused) |

Falling is immediate. Climbing back needs three extra points, so a device does not flap between states.

A failed check normally puts the device **on hold** until an operator decides. There is one exception: a
device that runs firmware that is genuine but too old recovers by itself after the update. When the
identity itself is in doubt (a clone, or a state that went backwards), releasing is not possible and the
device has to enroll again with a new token.

## Trust score

```text
score = posture (0-100) × reputation (0-1) × freshness (0-1)       at most 20 if any check failed
```

| Factor | Question | Built from |
|---|---|---|
| Posture | What *is* the device? | Identity 25, firmware 35, boot configuration 20, newest release 10, hardware root 10 |
| Reputation | What does it *do*? | Loses 5–30 % per incident. Half of the loss heals in three minutes |
| Freshness | What do we *still know*? | 1 while the result is valid, then it decays |

The factors are multiplied. With a sum, perfect identity and good behaviour would make up for unknown
firmware.

## Design decisions

| Decision | Why | Price |
|---|---|---|
| Python for the gateway | The logic is readable, and `cryptography` (OpenSSL) does the cryptography | One core; see the [results](results.md) |
| Own framing over TLS instead of MQTT | Attestation state decides about every message. A broker would sit outside that decision | No off-the-shelf clients |
| ECDSA P-256 everywhere | Supported by TLS 1.3, MCUboot, mbedTLS, COSE | Not post-quantum |
| Deterministic CBOR only | One value has one encoding, so signatures cannot be ambiguous | The parser refuses some valid CBOR |
| `appraise()` is a pure function | Each rule can be tested alone, and the same input gives the same verdict | State has to be passed in |
| Trust results are never loaded from disk | After a restart every device proves itself again | A short gap after a restart |
| SQLite | Crash-safe storage without a server | One gateway per database |
| Dashboard without a framework or build step | A strict content security policy, nothing from a CDN | More code by hand |

## Audit log

Each entry contains the hash of the previous one. Every 64 entries, and at shutdown, the gateway signs the
newest hash. `trustmesh audit` checks the chain and the signatures. Editing, removing or reordering entries
breaks it.

Someone who can write to the file can still cut off the end together with its checkpoints. Copy the
checkpoints to another machine if that matters.

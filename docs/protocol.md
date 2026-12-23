# Protocol

This page is precise enough to write another device. `tests/test_identity.py` contains fixed test vectors
for the key derivation, and the C firmware is tested against the Python gateway.

`||` joins byte strings. `H` is SHA-256. All signatures are ECDSA P-256 with SHA-256 (ES256).

## Transport

TLS 1.3 only, with certificates on both sides and ALPN `trustmesh/1`. A frame is a 4-byte big-endian length
followed by deterministic CBOR (RFC 8949, section 4.2.1): `[type, body]`. Before the first good
attestation a frame may have 8 KiB, afterwards 64 KiB.

| # | Message | From | Body |
|---:|---|---|---|
| 1 | HELLO | Device | `device_cert`, and `token` on the first connection |
| 2 | CHALLENGE | Gateway | `nonce` (32 bytes), `session` (16 bytes), `lifetime` |
| 3 | EVIDENCE | Device | Signed evidence |
| 4 | RESULT | Gateway | Verdict, state, signed attestation result |
| 5 | RESULT_ACK | Device | Empty: the continuity chain was stored |
| 6 | TELEMETRY | Device | `id`, `topic`, `data` |
| 7 | ACK | Gateway | Outcome of a TELEMETRY or REQUEST |
| 8 | REQUEST | Device | `id`, `target`, `action` |
| 9 | COMMAND | Gateway | `id`, `action`, `source` |
| 10 | COMMAND_DONE | Device | `id`, `ok` |
| 11–14 | FW_OFFER, FW_PULL, FW_CHUNK, FW_STATUS | Both | Signed manifest, then the image in 16 KiB pieces |
| 15 | ERROR | Gateway | `code`, `message`; the connection then closes |

## Device identity (DICE)

```text
CDI_0    = HMAC(UDS,   H(bootloader))
DeviceID = P-256 key derived from CDI_0
CDI_1    = HMAC(CDI_0, H(TcbInfo))
Alias    = P-256 key derived from CDI_1
```

- **UDS** is a 32-byte random secret, unique per chip.
- **TcbInfo** is the DER structure `DiceTcbInfo` (OID 2.23.133.5.4.1) with vendor, model, version, security
  version, firmware hash and the flags *not secure* and *debug*.
- A P-256 key is derived with HKDF-SHA256 (salt `TrustMesh-DICE-v1`, a label per key): 48 bytes, reduced
  modulo *n* − 1, plus 1. This is the "extra random bits" method of FIPS 186-5. `keys.derive_p256` and
  `tm_dice.c` do the same.

The device sends this chain: Alias certificate (issued by DeviceID at boot, with TcbInfo as a **critical**
extension), then DeviceID certificate (issued by the manufacturer, with the assurance level). The gateway
checks key usages, the client-authentication purpose and that no unknown critical extension is present.

## Evidence

An Entity Attestation Token (RFC 9711) in `COSE_Sign1` (RFC 9052), signed by the Alias key.

| Claim | Key | Meaning |
|---|---:|---|
| nonce | 10 | The challenge |
| ueid | 256 | Device id |
| hwmodel | 259 | Model |
| uptime | 261 | Seconds since boot |
| dbgstat | 263 | Debug port status |
| eat_profile | 265 | `tag:trustmesh.example,2026:evidence/v1` |
| bootcount, bootseed | 267, 268 | Boot counter and random value of this boot |
| swname, swversion | 270, 271 | Application |
| firmware | −70001 | Hash that the firmware claims to have |
| binding | −70002 | Channel binding, see below |
| continuity | −70003 | Head of the continuity chain |
| boot | −70004 | Secure boot, flash encryption, rollback counter |
| platform | −70005 | `simulator`, `qemu-esp32c3` or `esp32c3` |

The negative keys are in the range that the CWT registry reserves for private use. The `platform` claim is
information for people. It never raises trust, because the device writes it itself.

**The firmware hash that counts is the one in the certificate**, not claim −70001. The boot layer put it
there before the application started. The claim is only compared with it: a difference exposes firmware that
lies.

### Channel binding

```text
binding = H("TrustMesh-binding-v1" || H(gateway certificate) || H(Alias public key) || session)
```

The device uses the certificate it saw in the handshake. A machine in the middle with any other
certificate therefore gets evidence that the real gateway refuses. RFC 9266 `tls-exporter` would be the
standard way, but Python's `ssl` module does not offer it.

## Continuity chain

DICE proves which key signs. It cannot show that a key exists only once. If an attacker reads *all* secrets
of a chip, the copy is cryptographically perfect. The continuity chain catches the copy by its history:

```text
head_0     = H("TrustMesh-continuity-v1-genesis" || enrollment token)
head_(n+1) = H("TrustMesh-continuity-v1" || head_n || nonce || H(evidence))
```

Device and gateway both store the head, and evidence contains it. As soon as the copy attests once, its
chain moves on and the original still has the old head. The next time either of them shows an old head,
the gateway sees the fork, quarantines the identity and asks for a new enrollment.

```mermaid
sequenceDiagram
  participant A as Original
  participant G as Gateway
  participant B as Copy
  A->>G: Evidence with head 7
  Note over A,G: Both store head 8
  Note over B: Attacker copies everything: head 8
  B->>G: Evidence with head 8
  Note over G,B: Both store head 9
  A->>G: Evidence with head 8
  Note over G: Expected 9: the history has forked.<br/>Quarantine, new enrollment needed
```

A lost connection must not look like a clone. The gateway therefore keeps the previous head until the device
confirms the new one with RESULT_ACK, and accepts both until then.

**Limits.** The chain finds the copy when *both* are used. If the original is destroyed, the copy goes
undetected. It also cannot tell which one is the original, so it stops both.

## Attestation result

An EAR (draft-ietf-rats-ear-04) as a signed CWT with an AR4SI trust vector (draft-ietf-rats-ar4si-11).

| AR4SI claim | Affirming | Warning | Contraindicated |
|---|---|---|---|
| Instance identity | 2: recognised, history unbroken | | 96: replayed, relayed, cloned. 99: bad signature |
| Configuration | 2: secure boot on, debug closed | 32: secure boot off | 96: debug port open |
| Executables | 3: approved release | 32: withdrawn release | 96: unknown, forged or below the minimum version |
| Hardware | 2: only at AL2 | | |
| Storage | 2: only at AL2 with flash encryption | | |

The worst claim decides the overall status. A claim that cannot be judged is **left out**: AR4SI has no
value for "simulated", so for AL0 and AL1 the result makes no statement about hardware.

## Firmware

Images use the MCUboot format. The protected area contains the security counter (`SEC_CNT`) and the device
class (`UUID_CID`), and is covered by the signature. A release manifest, signed with a second key, says
that this hash is current for this model.

A device installs an update only if both signatures are valid, the model fits, and the security version is
not lower than its rollback counter. The gateway enforces its own minimum version on top of that. Raising
the minimum is permanent.

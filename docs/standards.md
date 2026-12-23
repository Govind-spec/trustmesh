# Standards and related work

## Comparison

| | What it is | What TrustMesh takes from it | What is different |
|---|---|---|---|
| **[Veraison](https://github.com/veraison/docs/blob/main/project-overview.md)** | Open-source components for attestation verification services, in Go | Roles, separate reference values and endorsements, the EAR result format | Veraison verifies many evidence formats and leaves the action to a relying party. TrustMesh verifies one profile and includes the relying party: score, quarantine, commands. It uses a small release manifest instead of CoRIM |
| **[MCUboot](https://docs.mcuboot.com/design.html)** | Bootloader for microcontrollers | The image format with protected TLVs, security counter and class id. Tests read and write images with the original `imgtool` | MCUboot decides *on the device* whether to boot. TrustMesh also tells the network what booted, and needs a second signature that says the release is current |
| **[DICE](https://trustedcomputinggroup.org/resource/dice-attestation-architecture/)** (TCG) | Identity from a chip secret and measurements | Layering, Alias certificate, `DiceTcbInfo` | The first layer is not in ROM on the ESP32-C3; see [Assurance levels](attestation-tiers.md). The Alias key is also the TLS key |
| **[ESP32 Secure Boot v2](https://docs.espressif.com/projects/esp-idf/en/v5.5.5/esp32c3/security/secure-boot-v2.html)** and flash encryption | Signature check in ROM, encrypted flash | Used directly as the base of AL2 | They stop bad code on the device, but tell nobody. Attestation adds the remote proof, the exact version and a reaction |

Commercial cloud services, for example AWS IoT Device Defender or Azure Device Provisioning Service, also
handle identity and behaviour. This project did not study or test them, so it makes no comparison.

## Standards used

| Document | Used for | Status in December 2026 |
|---|---|---|
| [RFC 9334](https://www.rfc-editor.org/rfc/rfc9334) RATS architecture | Roles and terms | RFC |
| [RFC 9711](https://www.rfc-editor.org/rfc/rfc9711) Entity Attestation Token | Evidence | RFC |
| [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052) COSE, [RFC 8949](https://www.rfc-editor.org/rfc/rfc8949) CBOR, [RFC 8392](https://www.rfc-editor.org/rfc/rfc8392) CWT | Signatures and encoding | RFC |
| [EAR, draft-ietf-rats-ear-04](https://www.ietf.org/archive/id/draft-ietf-rats-ear-04.txt) | Attestation result | **Draft**, may change |
| [AR4SI, draft-ietf-rats-ar4si-11](https://datatracker.ietf.org/doc/draft-ietf-rats-ar4si/) | Trust vector | **Draft**, may change |
| TCG DICE Attestation Architecture v1.1 | Key layering, TcbInfo | Published |
| [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) TLS 1.3, [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280) X.509 | Transport and certificates | RFC |
| FIPS 186-5, [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) HKDF | Deriving P-256 keys | Published |
| [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) Zero Trust Architecture | Principles below | Published |

"Used" means implemented from the text and tested here. Nobody has certified conformance.

## Zero trust in practice

| Principle | Where to see it |
|---|---|
| Never trust the network | TLS with certificates on both sides, even on the local network |
| Verify explicitly | Evidence is judged by a verifier, against signed reference values |
| Verify continuously | New attestation every 45 seconds; trust is never loaded from disk |
| Least privilege | `policy.toml` grants topics and actions per role, everything else is denied |
| Assume breach | Reputation, plausibility checks, quarantine, revocation, signed audit log |

## Cryptographic libraries

TrustMesh contains no implementation of a cryptographic algorithm.

| Where | Library |
|---|---|
| Gateway and simulator | [`cryptography`](https://cryptography.io) (OpenSSL), Python's `ssl`, `hmac`, `hashlib` |
| ESP32-C3 | mbedTLS 3.6 from ESP-IDF v5.5, and the chip's HMAC peripheral |

It does contain its own *formats and protocols* on top: COSE_Sign1 messages, TcbInfo encoding, the
continuity chain and the channel binding. Those are the parts a reviewer should look at first.

## Lessons from other projects' bugs

- [CVE-2024-28183](https://nvd.nist.gov/vuln/detail/CVE-2024-28183): ESP-IDF's anti-rollback check could be
  bypassed because the bootloader read flash twice. TrustMesh requires a newer ESP-IDF, and the gateway
  enforces a minimum version of its own.
- [AR2023-007](https://documentation.espressif.com/AR2023-007%20Security%20Advisory%20Concerning%20Bypassing%20Secure%20Boot%20and%20Flash%20Encryption%20using%20CPA%20and%20FI%20attack%20on%20ESP32-C3%20and%20ESP32-C6%20EN.html):
  a hardware weakness of the ESP32-C3 that limits what AL2 can promise.

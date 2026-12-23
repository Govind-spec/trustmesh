# Threat model

## What is worth protecting

1. **Actions**, such as opening a door. The worst case is an unauthorized command.
2. **Data**: false readings that lead to wrong decisions.
3. **Identities**: device secrets, signing keys, the operator login.
4. **The record** of what happened.

## Attackers

| Attacker | Can | Cannot |
|---|---|---|
| **Network** | Read, change, drop, replay and inject traffic; run a fake gateway | Break TLS 1.3 or P-256 |
| **Outsider with hardware** | Buy genuine devices, build copies | Get the manufacturer key |
| **Remote code execution** | Run code in the application of a genuine device, use its Alias key while it runs | In the design: reach the boot layer's secrets. On the ESP32-C3 it can, see [Assurance levels](attestation-tiers.md#what-al2-does-not-promise) |
| **Physical** | Open a device, rewrite flash, use debug ports. Below AL2: read all secrets | At AL2: read eFuse keys or flash content without laboratory equipment |
| **Supply chain** | Steal *one* of the two firmware signing keys | Steal both |

## Defences and proof

Every scenario runs over real TLS connections, and every one is repeated in the test suite.
`tests/test_ablation.py` removes the defences marked ● one at a time and checks that the attack then
succeeds. Without that check, a test could pass for the wrong reason.

| Threat (STRIDE) | Defence | Scenario | Removed in a test |
|---|---|---|:-:|
| Counterfeit device (S) | Manufacturer certificate checked in the TLS handshake | `counterfeit` | |
| Genuine device that nobody enrolled (S) | Registry; one-time token | `unregistered` | |
| Stolen enrollment token (S) | Works once, for 15 minutes; only its hash is stored | `stolen-token` | ● |
| Downgrade to plaintext or old TLS (T, I) | TLS 1.3 only, certificates on both sides | `legacy-client` | |
| Fake gateway (S) | The device trusts only the mesh CA | `rogue-gateway` | |
| Modified firmware (T) | DICE measurement compared with signed releases | `tampered` | ● |
| Firmware that lies about itself (S, T) | The certified hash counts, not the claimed one | `forged-measurement` | ● |
| Replayed evidence (S) | 256-bit nonce, used once, valid for 10 seconds | `replay` | ● |
| Evidence from a healthy device (S) | Evidence key = TLS key; channel binding | `borrowed-evidence` | |
| Old, vulnerable firmware (E) | Rollback counter on the device, minimum version at the gateway | `downgrade` | ● |
| Perfect copy of a device (S) | Continuity chain | `clone` | ● |
| Open debug port (E) | Boot configuration in the certificate | `debug-port` | ● |
| Trusted device that attacks others (E) | Least privilege per role; reputation | `lateral-movement` | ● |
| Flooding, false data (D, T) | Rate limit; plausible ranges | `flood` | ● ● |
| Stolen device (S) | Revocation cuts the live session | `revocation` | |
| Vulnerability in a current release (E) | Withdrawal restricts devices at once, then updates them | `vulnerable-release` | |

Further tests cover what a scenario cannot show:

| Area | Test |
|---|---|
| Broken and hostile input: every byte of a message or image changed, random input, oversized frames | `test_codec.py`, `test_firmware.py`, `test_gateway.py` |
| Certificates with wrong usages, names, dates, issuers or unknown critical extensions | `test_identity.py` |
| Dashboard: login limit, cross-site requests, DNS rebinding, security headers, session end, no login only in the lab | `test_api.py` |
| Audit log: edited, deleted and reordered entries | `test_store.py` |
| Memory errors in the C parser: 20 000 inputs under AddressSanitizer and UndefinedBehaviorSanitizer | `test_esp32.py` |
| The C firmware: patched image, cloned flash and fuses, Secure Boot | `test_esp32_qemu.py` |

## Not defended

These are known limits, not bugs.

**Devices**

- **Compromise at run time.** Attestation measures what was *loaded*. An exploit in genuine firmware does
  not change the measurement. Least privilege, plausibility checks and reputation limit the damage, but do
  not detect the exploit.
- **Physical attacks on the ESP32-C3.** Espressif's advisory
  [AR2023-007](https://documentation.espressif.com/AR2023-007%20Security%20Advisory%20Concerning%20Bypassing%20Secure%20Boot%20and%20Flash%20Encryption%20using%20CPA%20and%20FI%20attack%20on%20ESP32-C3%20and%20ESP32-C6%20EN.html)
  describes how power analysis combined with voltage glitches bypasses flash encryption and Secure Boot on
  this chip. There is no software or hardware fix. The attack takes days per device and laboratory
  equipment. Because every TrustMesh device has its own secret, it yields one device, not all of them.
- **A copy whose original is gone.** The continuity chain needs both to appear.
- **Expiry of the gateway certificate** is not checked by the ESP32, which has no trusted clock.

**Gateway and operator**

- **A compromised gateway** controls its network. It cannot create device identities or firmware releases.
- **Anyone who can log in** has all rights. There are no separate operator roles.
- **Login lockout.** Five wrong tokens lock everyone out for a minute. An attacker who reaches the login
  page can use that to annoy the operator. The page is bound to localhost by default.
- **Cutting off the end of the audit log** together with its checkpoints, by someone with write access to
  the file.
- **Denial of service by bandwidth.** Unauthenticated connections are limited in number and time, but a
  flood that fills the network link is out of scope.

**Demo set-up**

- **The lab has no login.** `trustmesh lab` answers only on localhost and refuses requests that come from other
  websites, but every program and user on the same computer can operate it. It holds nothing real. The code
  refuses to start any other dashboard without a login.
- `trustmesh init` writes manufacturer, build, release and gateway keys into one folder, unencrypted. Real
  deployments keep them on separate machines, the signing keys in an HSM.
- P-256 is not safe against a large quantum computer.

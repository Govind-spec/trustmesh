# Measured results

Written by `python tools/bench.py`. Raw numbers: [results.json](results.json).

Apple M4, 10 cores · Darwin 27.2.0 · Python 3.12.13 · cryptography 51.0.1 · 2026-12-23 · load average 5.5 at the start

Gateway and devices ran on one machine over loopback, and the devices were the Python simulator. These numbers describe this software. They say nothing about a radio network or about the speed of an ESP32.

## Detection

**320 of 320 attack runs were stopped.** 0 false alarms in 780 attestations of genuine devices.

These are the attacks that the project was designed against, so a full score shows that the defences work as designed. It is not a detection rate for unknown attacks. `tests/test_ablation.py` removes the defences one at a time and checks that the attack then succeeds.

The time runs from the attacker's move to the refusal or state change, as each scenario defines it.

| Attack | Stopped by | Runs stopped | Median | Slowest |
|---|---|---:|---:|---:|
| Counterfeit device | Manufacturer certificate checked in TLS | 20/20 | 12.3 ms | 15.3 ms |
| Genuine but not enrolled | Enrollment registry | 20/20 | 14.4 ms | 19.1 ms |
| Reused enrollment token | Single-use tokens | 20/20 | 15.3 ms | 18.0 ms |
| Plaintext and old TLS | TLS 1.3 only, client certificate required | 20/20 | 8.4 ms | 11.9 ms |
| Fake gateway | Device trusts only the mesh CA | 20/20 | 8.1 ms | 13.5 ms |
| Backdoored firmware | DICE measurement against signed releases | 20/20 | 19.3 ms | 20.8 ms |
| Firmware that lies | Hash certified by the boot layer | 20/20 | 19.7 ms | 23.0 ms |
| Replayed evidence | Single-use 256-bit nonce | 20/20 | 5.5 ms | 6.3 ms |
| Relayed evidence | TLS key and evidence key are the same | 20/20 | 22.7 ms | 26.5 ms |
| Firmware downgrade | Rollback fuse, then minimum security version | 20/20 | 23.2 ms | 27.1 ms |
| Cloned device | Continuity chain | 20/20 | 36.2 ms | 41.0 ms |
| Open debug port | Certified boot configuration | 20/20 | 21.5 ms | 27.2 ms |
| Compromised insider | Least privilege and reputation | 20/20 | 5.1 ms | 6.8 ms |
| Flood and false data | Rate limit and plausibility checks | 20/20 | 38.6 ms | 68.2 ms |
| Stolen device | Live revocation | 20/20 | 6.2 ms | 6.5 ms |
| Vulnerable release | Withdrawal and automatic recovery | 20/20 | 19.5 ms | 27.5 ms |

## Cost of one attestation

| Operation | Median | 95th percentile | Samples |
|---|---:|---:|---:|
| Device: boot (check image, DICE, issue Alias certificate) | 0.84 ms | 1.32 ms | 300 |
| Device: build and sign evidence | 0.24 ms | 0.30 ms | 500 |
| Verifier: appraise evidence | 0.33 ms | 0.54 ms | 1000 |
| Verifier: sign the attestation result | 0.16 ms | 0.26 ms | 500 |
| Boot, TLS 1.3, enrollment, attestation and verdict together | 16.40 ms | 18.63 ms | 60 |

Signed evidence is 450 bytes. The signed attestation result is 447 bytes.

## Many devices at once

All devices boot, connect, enroll and attest at the same moment, then attest twice more and send ten messages each. Devices and gateway share one Python process and one core, so the gateway alone would be faster. **Retried** counts devices whose first connection the operating system reset, because its accept queue was full (128 entries on macOS). They connected again by themselves.

| Devices | All trusted after | Joins per second | Retried | Attestations | False alarms | Messages per second |
|---:|---:|---:|---:|---:|---:|---:|
| 10 | 0.14 s | 71 | 0 | 30 | 0 | 4023 |
| 50 | 0.68 s | 74 | 0 | 150 | 0 | 4336 |
| 200 | 3.17 s | 63 | 72 | 600 | 0 | 3744 |

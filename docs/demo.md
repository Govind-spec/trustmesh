# Demo script: five minutes

Start this before you present, and open the link it prints:

```bash
trustmesh lab --pace 1.5
```

| Time | Do | Say |
|---:|---|---|
| 0:00 | Show the eight trusted devices. Open `lobby-temp` | "Eight devices are online. None is trusted because it is on my network. Each one proves every 45 seconds which firmware it runs." |
| 0:45 | In the drawer, point at the score and at *Hardware: no statement* | "The score is 90, not 100. These devices are simulated, so the system refuses to say anything about hardware. Only the manufacturer's certificate could change that." |
| 1:15 | Run **Counterfeit device** | "A perfect copy without the manufacturer's key. It does not get past the TLS handshake." It appears under *Refused at the door* |
| 1:45 | Run **Backdoored firmware** | "Now the attacker opens a real device and flashes a backdoor. The device still has its identity, but the key derived from the firmware is different. Quarantine, in milliseconds." |
| 2:30 | Run **Firmware that lies** | "This implant reports the hash of the genuine firmware. It does not help: the boot layer certified the real hash before the implant started." |
| 3:00 | Run **Cloned device** | "Here the attacker has *every* secret. Cryptography alone cannot tell the two apart. Their histories can." |
| 3:45 | Run **Firmware downgrade** | "An old version with a valid signature. It is refused, the device updates itself and recovers without me." |
| 4:15 | Open **Firmware**, then **Audit log** | "Every decision is in a signed, chained log." |
| 4:30 | Show [results](results.md) | "320 attack runs, all stopped, no false alarm. I also removed the defences one at a time to check that the attacks then work." |

## Questions you should expect

**Is this real attestation?**
On the simulator, no, and it says so. The protocol and the verifier are real. A hardware-backed statement needs
an ESP32-C3 with burned fuses. That path runs in the emulator and has not been tried on a chip.

**Why is a device certificate not enough?**
It says who the device *was* at the factory. It says nothing about the firmware that runs now.

**What if the malicious firmware copies the good hash?**
Then its claim and its certificate disagree. The certificate was made before the firmware started.

**Why multiply the factors of the score?**
With a sum, a perfect identity would make up for unknown firmware.

**What can it not detect?**
An exploit in memory, while genuine firmware runs. Least privilege and reputation limit it. See the
[threat model](threat-model.md#not-defended).

**Why not MQTT?**
Every message needs a decision from the current trust state. A broker would sit between the state and the
message.

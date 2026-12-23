# Security policy

TrustMesh is a portfolio and teaching project. It has had no independent review. Do not use it to protect
people or valuable property.

## Reporting a problem

Please use **Report a vulnerability** in the *Security* tab of the GitHub repository, not a public issue. The
owner has to enable private vulnerability reporting there once. Useful reports contain the version, the
steps, and what an attacker gains.

Look at [Not defended](docs/threat-model.md#not-defended) first: it lists the known limits.

## Handling keys

- `var/` and `out/` contain private keys and device secrets. Git ignores both.
- `trustmesh init` puts the keys of four different owners in one folder, for the demo. Separate them in real use.
- `secure_boot_signing_key.pem` decides which firmware your chips accept, for ever. Keep a backup offline.

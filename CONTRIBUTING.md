# Contributing

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
```

Before a pull request:

```bash
.venv/bin/ruff check . && .venv/bin/ruff format --check . && .venv/bin/pytest -n 6
```

Rules that keep the project honest:

1. **Never write a cryptographic algorithm.** Use `cryptography`, `ssl` or mbedTLS.
2. **Fail closed.** An unknown field, extension, state or message is refused.
3. **A new defence needs three things:** a scenario or test that attacks it, a case in
   `tests/test_ablation.py` that removes it, and a line in the [threat model](docs/threat-model.md).
4. **The attacker's word is not evidence.** Tests check what the gateway recorded, not what the attacking
   client reports.
5. **Do not overstate.** Simulated results are called simulated. A new limit goes into the documentation in
   the same change.
6. **Protocol changes** need new test vectors, and the C firmware has to follow.

New scenarios go into `src/trustmesh/sim/scenarios.py`. The dashboard, the `demo` command, the tests and the
benchmark pick them up from there.

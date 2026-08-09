## Scope

Describe the protocol or implementation change and its compatibility impact.

## Verification

- [ ] Tests cover valid, corrupted, malformed, and resource-limit paths.
- [ ] `ruff check`, `ruff format --check`, strict `mypy`, and `pytest` pass.
- [ ] Wire changes include a versioning decision and deterministic vectors.
- [ ] No private keys, sensitive payloads, or real captured documents are included.
- [ ] Security behavior is not gated behind Pro functionality.

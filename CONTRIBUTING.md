# Contributing to `@syzygy-pqc/case-verify`

Thank you for contributing to `@syzygy-pqc/case-verify`! This project is 100% free and open source under the **Apache License 2.0**, maintained by **Syzygy Holdings B.V. (Standalone EU Entity)** and **Syzygy Defense, Inc. (Standalone US Entity)**.

## Core Engineering & Lawful Invariants

All pull requests **must** preserve the following invariants:

1. **Zero External Runtime Dependencies**: `"dependencies": {}` in `package.json` must remain empty. Only standard Node.js (>= 18) built-in ESM modules (`node:crypto`, `node:fs`, `node:path`, `node:os`, `node:url`, `node:child_process`, `node:test`, `node:assert/strict`) are permitted.
2. **Strict Lawful, Zero-Exploit Boundary**: This repository is strictly for lawful, warrant-authorized or consent-authorized, court-admissible forensic evidence verification. Pull requests introducing exploit tooling, unauthorized access techniques, or covert surveillance functionality will be rejected immediately.
3. **Standalone Legal Entity Attribution**: Always attribute `Syzygy Holdings B.V. (Standalone EU Entity)` and `Syzygy Defense, Inc. (Standalone US Entity)` accurately as separate standalone legal entities.
4. **Deterministic & Offline Execution**: Verification reports, Dual-PQC digest computations, Merkle inclusion proof checks, and OASIS SARIF 2.1.0 outputs must be 100% deterministic with zero network calls.
5. **36-Rule Parity & Test Coverage**: Every rule in `src/rules.mjs` (`CV-001`..`CV-036`) must have corresponding positive and negative test coverage in `test/caseVerify.test.mjs`, and both EU and US sample bundles must continue to pass `36/36` rules cleanly.

## Development Workflow

```bash
# 1. Clone the repository
git clone https://github.com/arrowv14342492abdoul-ship-it/syzygy-case-verify.git
cd syzygy-case-verify

# 2. Run the full zero-dependency Node.js test suite (Node >= 18)
npm test
# or directly:
node --test test/caseVerify.test.mjs

# 3. Run the built-in CLI self-test
node ./bin/syzygy-case-verify.mjs selftest

# 4. Inspect CLI usage and rules
node ./bin/syzygy-case-verify.mjs --help
node ./bin/syzygy-case-verify.mjs rules
```

## License

By submitting a contribution, you agree that your work is licensed under the [Apache License 2.0](./LICENSE).

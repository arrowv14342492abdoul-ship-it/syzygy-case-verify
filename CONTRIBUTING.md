# Contributing to `@syzygy-pqc/case-verify`

Thank you for contributing to `@syzygy-pqc/case-verify`, maintained under the Apache License 2.0 by **Syzygy Holdings B.V. (Standalone EU Entity)** and **Syzygy Defense, Inc. (Standalone US Entity)**.

## Engineering & Lawful DFIR Invariants
1. **Strict 1-Dependency Floor:** Only `@noble/post-quantum` is permitted in `dependencies`; all UCO/CASE graph analysis, RFC 6962 Merkle verification, SARIF 2.1.0, and CycloneDX 1.6 CBOM exporters must remain pure Node.js (`>= 22.0.0`) ESM.
2. **Real Cryptographic Verification Only:** `CV-010` (`ML-DSA-87`) and `CV-011` (`SLH-DSA-256s`) MUST perform real cryptographic verification (`ml_dsa87.verify` / `slh_dsa_*_256s.verify`) — never length-only stubs. Every PR must preserve negative tests proving forged random and 1-bit-flipped signatures fail.
3. **Strict Lawful Boundary:** Strictly read-only, warrant/consent-authorized, zero-exploit courtroom evidence verification. Any PR introducing exploit payloads, unauthorized device-unlock tooling, or unverified legal claims will be rejected.
4. **Standalone Dual-Entity Hygiene:** Keep standalone EU (`Syzygy Holdings B.V.`) and independent standalone US (`Syzygy Defense, Inc.`) legal boundaries intact.

## Local Test Commands
```bash
node --test test/caseVerify.test.mjs
node bin/syzygy-case-verify.mjs selftest
npm pack --dry-run
```

# Security Policy — `@syzygy-pqc/case-verify`

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.1.x` | Yes |
| `< 1.1.0` | Upgrade to `1.1.0` (adds real FIPS 204/205 verification) |

## Cryptographic & Dependency Posture
- **Runtime Dependencies (`1`):** Uses strictly `@noble/post-quantum` (`^0.8.0`) alongside Node.js (`>= 22`) built-ins (`node:crypto`, `node:fs`, `node:path`) for portable, real mathematical verification of **FIPS 204 ML-DSA-87** (`CV-010`) and **FIPS 205 SLH-DSA-256s** (`CV-011`) across Node 20/22/24.
- **Merkle Inclusion (`CV-012`):** Uses RFC 6962 single-byte domain separation (`0x00` leaf / `0x01` internal node) over SHA3-512 with strict deterministic `(leafIndex, treeSize)` bit-position verification.
- **Offline & Read-Only:** Performs zero outbound network calls, zero telemetry, and zero file mutations outside explicit `--out` / `--sarif-out` / `--cbom-out` targets.
- **Lawful Boundary:** Strictly read-only verification of warrant-authorized or consent-authorized UCO/CASE 1.3+ forensic evidence bundles. Never accepts or executes exploit payloads.

## Reporting a Vulnerability
Report security issues privately via GitHub Security Advisories (`arrowv14342492abdoul-ship-it/syzygy-case-verify`) or `security@syzygy-pqc.eu`.

Maintained by **Syzygy Holdings B.V. (Standalone EU Entity)** & **Syzygy Defense, Inc. (Standalone US Entity)**.

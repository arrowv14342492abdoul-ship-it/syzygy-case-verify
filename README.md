# `@syzygy-pqc/case-verify`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fcase-verify?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/case-verify)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Runtime Deps: 1 (@noble/post-quantum)](https://img.shields.io/badge/deps-1%20(%40noble%2Fpost--quantum)-0ea5e9.svg)](./package.json)
[![UCO/CASE 1.3+](https://img.shields.io/badge/UCO%2FCASE-1.3%2B-informational.svg)](https://caseontology.org/)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-purple.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![CycloneDX 1.6 CBOM](https://img.shields.io/badge/CycloneDX-1.6%20CBOM-06b6d4.svg)](https://cyclonedx.org/)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=case-verify&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

Maintained as Free Apache-2.0 Open-Core software by **Syzygy Holdings B.V. (Standalone EU Entity)** and **Syzygy Defense, Inc. (Standalone US Entity)**.

> **Strict Lawful Boundary:** `@syzygy-pqc/case-verify` performs **100% lawful, warrant-authorized or consent-authorized, zero-exploit, read-only court-admissible DFIR verification only**. It enables judges, defense counsel, prosecutors, accredited forensic laboratories, and appellate reviewers to independently verify the cryptographic integrity and statutory admissibility of UCO/CASE 1.3+ forensic evidence bundles offline on air-gapped systems.

---

## Why `@syzygy-pqc/case-verify` (`v1.1.0`)?

Modern digital evidence challenges rarely turn on a single checksum. Across European and U.S. courts, digital exhibits face simultaneous admissibility scrutiny under **CJEU Grand Chamber Case C-548/21**, the **U.S. Fourth Amendment & FRE 902(14)**, **eIDAS 2.0 (`ETSI EN 319 422`)**, **UK FSR Code of Practice v2 (`§97.4` & `§31.3`)**, **NIST CFTT v3.3**, **ISO/IEC 17025**, **ISO 21043-2/4/5**, **C2PA 2.1/2.2** synthetic media challenges, and the **EU AI Act Annex III**.

- **Minimal Audited Dependency Floor (`1` dep: `@noble/post-quantum`):** Built on Node.js (`>= 22.0.0`) standard library built-ins (`node:crypto`, `node:fs`, `node:path`) plus `@noble/post-quantum` (`^0.8.0`) for **real mathematical verification** of FIPS 204 `ML-DSA-87` and FIPS 205 `SLH-DSA-256s` signatures across Node 20/22/24. Zero telemetry, 100% offline.
- **36 Deterministic Courtroom Verification Rules (`CV-001`..`CV-036`)** organized into **6 statutory audit families** (6 rules per family).
- **Real Dual-PQC Cryptographic Seal & RFC 6962 Merkle Verification (`CV-007`..`CV-012`):** Recomputes `SHA-512` (FIPS 180-4), `SHA3-512` (FIPS 202), and the length-extension-safe domain-separated `SHA3-512` dual-combiner over RFC 8785-aligned canonical JSON (`-0` normalized); **cryptographically verifies** **FIPS 204 `ML-DSA-87`** (`4,627 B` sig / `2,592 B` pk) and **FIPS 205 `SLH-DSA-256s`** (`29,792 B` sig / `64 B` pk) via `@noble/post-quantum` (rejecting random/forged bytes!); and verifies the **RFC 6962 (`0x00`/`0x01`) SHA3-512 binary Merkle inclusion proof** strictly bound to `(leafIndex, treeSize)`.
- **CJEU C-548/21, 4th Amendment & Statutory Metadata Attestations (`CV-013`..`CV-036`):** Verifies prior judicial/independent authorization, bounded date & app scope (`LED Art. 4(1)(c)`), active attorney-client & medical privilege filters, `ML-KEM-1024 + AES-256-GCM` M-of-N judicial escrow, zero unauthorized examiner views, `Brady` discovery parity, plus structured manifest/metadata schema attestations for `FRE 902(14)`, `eIDAS 2.0`, `UK FSR v2`, `NIST CFTT v3.3`, `ISO 21043-2/4/5`, `C2PA 2.1/2.2`, and `EU AI Act Annex III`. *(Note: `CV-019`, `CV-020`, and `CV-034` audit declared JSON-LD manifest attestations rather than parsing raw external ASN.1 X.509/C2PA JUMBF binaries.)*
- **Native OASIS SARIF 2.1.0, CycloneDX 1.6 CBOM & JSON Reports:** Single-pass CLI flags (`--sarif`, `--cbom`, `--sarif-out`, `--cbom-out`) for GitHub Code Scanning, court filing pipelines, and continuous laboratory validation.

---

## 10-Second Quickstart

Requires **Node.js >= 22.0.0** (`1` audited runtime dependency: `@noble/post-quantum`).

```bash
# Install with yarn
yarn add @syzygy-pqc/case-verify

# 1. Run built-in end-to-end self-test (EU 36/36, US 36/36, tampered fail, forged PQC fail, SARIF 2.1.0 & CycloneDX 1.6 CBOM)
yarn syzygy-case-verify selftest

# 2. Generate a valid EU or US sample UCO/CASE 1.3+ courtroom bundle (signed with real ML-DSA-87 + SLH-DSA-256s)
yarn syzygy-case-verify sample --jurisdiction EU --out exhibit-eu.case.json
yarn syzygy-case-verify sample --jurisdiction US --out exhibit-us.case.json

# 3. Verify a courtroom evidence bundle (text, JSON, OASIS SARIF 2.1.0, or CycloneDX 1.6 CBOM)
yarn syzygy-case-verify verify exhibit-eu.case.json --strict
yarn syzygy-case-verify verify exhibit-eu.case.json --sarif --out report.sarif --strict
yarn syzygy-case-verify verify exhibit-eu.case.json --cbom --out exhibit.cdx.json

# 4. List all 36 courtroom verification rules
yarn syzygy-case-verify rules --family DUAL_PQC_CRYPTO_SEAL --json
```

### CLI Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | `ADMISSIBLE_VERIFIED`, or `ADVISORY_WARNINGS` when `--strict` is **not** set |
| `1` | `REJECTED_TAMPERED_OR_NONCOMPLIANT`, `ADVISORY_WARNINGS` under `--strict`, or unreadable/invalid JSON bundle |
| `2` | Invalid CLI usage, missing required arguments, or unknown flags/subcommands |

---

## 36-Rule Courtroom Verification Catalog (`CV-001`–`CV-036`)

- **Family 1 (`UCO_CASE_PROVENANCE`, `CV-001`–`CV-006`):** UCO/CASE 1.3+ `@context`, UUID `@id` referential integrity, `InvestigativeAction` monotonicity, examiner/tool binding, provenance lineage, RFC 8785-aligned canonical JSON (`-0` normalized).
- **Family 2 (`DUAL_PQC_CRYPTO_SEAL`, `CV-007`–`CV-012`):** `SHA-512`, `SHA3-512`, length-extension-safe dual-combiner, **real `ML-DSA-87` verification (`4,627 B` / `2,592 B`)**, **real `SLH-DSA-256s` verification (`29,792 B` / `64 B`)**, and **RFC 6962 `0x00`/`0x01` SHA3-512 Merkle inclusion proof bound to `(leafIndex, treeSize)`**.
- **Family 3 (`CJEU_WARRANT_SCOPE`, `CV-013`–`CV-018`):** Prior judicial authorization (`CJEU C-548/21` / 4th Amend), bounded scope, privilege filter, `ML-KEM-1024 + AES-256-GCM` M-of-N escrow, zero unauthorized views, `Brady` full-image discovery hash.
- **Family 4 (`FRE902_EIDAS2_AFU72`, `CV-019`–`CV-024`):** `FRE 902(14)` metadata attestation, `eIDAS 2.0` (`ETSI EN 319 422`) profile attestation, UTC clock skew (`<= 250 ms` PASS), Faraday `>= 110 dB`, 72h AFU preservation, `ISO 21043-2` custody chain.
- **Family 5 (`UKFSR_CFTT_VALIDATION`, `CV-025`–`CV-030`):** `UK FSR v2 §97.4` & `§31.3`, `NIST CFTT v3.3`, `ISO/IEC 17025`, schema pinning, deterministic parser reproducibility hash.
- **Family 6 (`ISO21043_TROJAN_C2PA_AI`, `CV-031`–`CV-036`):** `ISO 21043-4` Bayesian LR, `SENTINEL-360` integrity telemetry, `ISO 21043-5` limitations, `C2PA 2.1/2.2` authenticity attestation, `EU AI Act Annex III` inline citations, strict AI-lead vs court-proof separation.

---

## Programmatic ESM API

```js
import {
  CASE_VERIFY_RULES,
  computeDualDigest,
  verifyCaseBundle,
  createSampleValidBundle,
  createSampleTamperedBundle,
  generateDualPqcKeyPair,
  sealCaseBundleWithDualPqc,
  formatSarif,
  formatCycloneDxCbom,
  formatTextReport,
} from '@syzygy-pqc/case-verify';

const bundle = createSampleValidBundle('EU');
const report = verifyCaseBundle(bundle, { strict: true });
console.log(report.verdict, report.passedCount, '/', report.totalRules);
const sarifDoc = formatSarif(report, 'exhibit-eu.case.json');
const cbomDoc = formatCycloneDxCbom(report, 'exhibit-eu.case.json', bundle);
```

---

## License & Standalone Legal Entities

Licensed under the [Apache License 2.0](./LICENSE).

Copyright 2026 **Syzygy Holdings B.V. (Standalone EU Entity)** & **Syzygy Defense, Inc. (Standalone US Entity)**.

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI (`1` dep: `@noble/post-quantum`), GitHub Actions, SARIF 2.1.0 & CycloneDX 1.6 CBOM | **€0 Forever** | `yarn add @syzygy-pqc/case-verify` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €349/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=case-verify&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Enterprise Suite (`SYZ-EVIDENTIA-OS DFIR`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=case-verify&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/dual-pqc-sign`) | **Micro-metered** | [`dual-pqc-sign`](https://syzygy-pqc.eu/api/x402/invoke/dual-pqc-sign) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->

# `@syzygy-pqc/case-verify`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fcase-verify?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/case-verify)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=case-verify&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

**Zero-Dependency, Free Apache-2.0 Open-Core Courtroom Evidence Verifier CLI for UCO/CASE 1.3+ Digital Forensic Bundles — 36 Deterministic Statutory Verification Rules (`CV-001`–`CV-036`), Dual-PQC Cryptographic Seal & Merkle Inclusion Verification, and OASIS SARIF 2.1.0 Reporting.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![Node.js >= 18](https://img.shields.io/badge/node-%3E%3D18.0.0-brightgreen.svg)](https://nodejs.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](./package.json)
[![UCO/CASE 1.3+](https://img.shields.io/badge/UCO%2FCASE-1.3%2B-informational.svg)](https://caseontology.org/)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-purple.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

Maintained as Free Apache-2.0 Open-Core software by **Syzygy Holdings B.V. (Standalone EU Entity)** and **Syzygy Defense, Inc. (Standalone US Entity)**.

> **Strict Lawful Boundary:** `@syzygy-pqc/case-verify` performs **100% lawful, warrant-authorized or consent-authorized, zero-exploit, read-only court-admissible DFIR verification only**. It enables judges, defense counsel, prosecutors, accredited forensic laboratories, and appellate reviewers to independently verify the cryptographic integrity and statutory admissibility of UCO/CASE 1.3+ forensic evidence bundles offline on air-gapped systems.

---

## Why `@syzygy-pqc/case-verify`?

Modern digital evidence challenges rarely turn on a single checksum. Across European and U.S. courts, digital exhibits face simultaneous admissibility scrutiny under **CJEU Grand Chamber Case C-548/21**, the **U.S. Fourth Amendment & FRE 902(14)**, **eIDAS 2.0 (`ETSI EN 319 422`)**, **UK FSR Code of Practice v2 (`§97.4` & `§31.3`)**, **NIST CFTT v3.3**, **ISO/IEC 17025**, **ISO 21043-2/4/5**, **C2PA 2.1** synthetic media challenges, and the **EU AI Act Annex III**.

`@syzygy-pqc/case-verify` provides a single, transparent, auditable, **zero-dependency** verifier:

- **Zero Runtime Dependencies (`"dependencies": {}`)**: Built strictly on Node.js (`>= 18`) standard library built-ins (`node:crypto`, `node:fs`, `node:path`). Zero transitive npm packages, zero telemetry, 100% offline.
- **36 Deterministic Courtroom Verification Rules (`CV-001`..`CV-036`)** organized into **6 statutory audit families** (6 rules per family).
- **Dual-PQC Cryptographic Seal Verification**: Recomputes `SHA-512` (FIPS 180-4), `SHA3-512` (FIPS 202), and the length-extension-safe domain-separated `SHA3-512` dual-combiner over canonical sorted-key UTF-8 JSON; validates exact **FIPS 204 ML-DSA-87** (4,627 B signature / 2,592 B public key) and **FIPS 205 SLH-DSA-256s** (29,792 B signature / 64 B public key) envelopes; and cryptographically verifies the **SHA3-512 binary Merkle root inclusion proof**.
- **CJEU C-548/21 & 4th Amendment Safeguards**: Verifies prior judicial/independent authorization, bounded date & app scope (`LED Art. 4(1)(c)`), active attorney-client & medical privilege filters, `ML-KEM-1024 + AES-256-GCM` M-of-N judicial escrow, zero unauthorized examiner views on sealed compartments, and full-image `Brady` / defense discovery parity.
- **Native OASIS SARIF 2.1.0 & JSON Reports**: Directly consumable by GitHub Code Scanning, court filing pipelines, and continuous laboratory validation workflows.

---

## Architecture

```mermaid
flowchart TD
    IN["UCO/CASE 1.3+ Evidence Bundle (.json)"] --> CANON["Canonical Sorted-Key UTF-8 Serializer (Excludes signatures & verificationReceipt)"]
    CANON --> DIGEST["Dual-Family Digest Engine (node:crypto: SHA-512 + SHA3-512 + Outer Sponge Dual-Combiner)"]
    IN --> RULES["36-Rule Deterministic Courtroom Engine (CV-001..CV-036)"]
    DIGEST --> RULES

    RULES --> F1["UCO_CASE_PROVENANCE (CV-001..006)"]
    RULES --> F2["DUAL_PQC_CRYPTO_SEAL (CV-007..012)"]
    RULES --> F3["CJEU_WARRANT_SCOPE (CV-013..018)"]
    RULES --> F4["FRE902_EIDAS2_AFU72 (CV-019..024)"]
    RULES --> F5["UKFSR_CFTT_VALIDATION (CV-025..030)"]
    RULES --> F6["ISO21043_TROJAN_C2PA_AI (CV-031..036)"]

    F1 & F2 & F3 & F4 & F5 & F6 --> VERDICT["Verdict: ADMISSIBLE_VERIFIED | ADVISORY_WARNINGS | REJECTED_TAMPERED_OR_NONCOMPLIANT"]
    VERDICT --> OUT_TXT["Plain-Text Courtroom Dossier"]
    VERDICT --> OUT_JSON["Structured JSON Verification Report"]
    VERDICT --> OUT_SARIF["OASIS SARIF 2.1.0 (36 Driver Rules)"]
```

---

## 10-Second Quickstart

Requires **Node.js >= 18.0.0** (zero external dependencies).

```bash
# Install globally (or run directly with node)
npm install -g @syzygy-pqc/case-verify

# 1. Run built-in end-to-end self-test (EU 36/36, US 36/36, tampered rejection, SARIF 2.1.0)
syzygy-case-verify selftest

# 2. Generate a valid EU or US sample UCO/CASE 1.3+ courtroom bundle
syzygy-case-verify sample --jurisdiction EU --out exhibit-eu.case.json
syzygy-case-verify sample --jurisdiction US --out exhibit-us.case.json

# 3. Verify a courtroom evidence bundle (text, JSON, or OASIS SARIF 2.1.0)
syzygy-case-verify verify exhibit-eu.case.json
syzygy-case-verify verify exhibit-eu.case.json --json --strict
syzygy-case-verify verify exhibit-eu.case.json --sarif --out report.sarif

# 4. List all 36 courtroom verification rules
syzygy-case-verify rules
syzygy-case-verify rules --family DUAL_PQC_CRYPTO_SEAL --json
```

### CLI Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | `ADMISSIBLE_VERIFIED`, or `ADVISORY_WARNINGS` when `--strict` is **not** set |
| `1` | `REJECTED_TAMPERED_OR_NONCOMPLIANT`, `ADVISORY_WARNINGS` under `--strict`, or unreadable/invalid JSON bundle |
| `2` | Invalid CLI usage, missing required arguments, or unknown flags/subcommands |

---

## 36-Rule Courtroom Verification Catalog

### Family 1: `UCO_CASE_PROVENANCE` (`CV-001`–`CV-006`)

| Rule ID | Severity | Check | Statutory / Standard Basis |
| :--- | :---: | :--- | :--- |
| `CV-001` | `CRITICAL` | UCO/CASE 1.3+ JSON-LD `@context` & version validation | CASE 1.3.0 / UCO 1.3.0 |
| `CV-002` | `CRITICAL` | Unique RFC 4122 UUID `@id` & zero dangling `@graph` references | UCO 1.3.0 Core Identity |
| `CV-003` | `CRITICAL` | `InvestigativeAction` UTC temporal monotonicity (`startTime <= endTime`) | CASE 1.3.0 / ISO/IEC 27037 |
| `CV-004` | `HIGH` | Examiner (`uco-identity:Person`) & instrument (`uco-tool:Tool`) identity binding | CASE 1.3.0 / ISO/IEC 17025 §6.2, §6.4 |
| `CV-005` | `HIGH` | Artifact provenance lineage (`case-investigation:ProvenanceRecord`) continuity | CASE 1.3.0 / ISO 21043-2 |
| `CV-006` | `MEDIUM` | Canonical UTF-8 JSON serialization idempotency (`RFC8785-JCS`) | RFC 8785 / Deterministic Hashing |

### Family 2: `DUAL_PQC_CRYPTO_SEAL` (`CV-007`–`CV-012`)

| Rule ID | Severity | Check | Statutory / Standard Basis |
| :--- | :---: | :--- | :--- |
| `CV-007` | `CRITICAL` | `SHA-512` canonical digest recomputation match (timing-safe) | NIST FIPS 180-4 / CNSA 2.0+ MAX |
| `CV-008` | `CRITICAL` | `SHA3-512` canonical digest recomputation match (timing-safe) | NIST FIPS 202 (Keccak Sponge) |
| `CV-009` | `CRITICAL` | Dual-Hash domain combiner (`SYZYGY-CASE-VERIFY-V1:DUAL-DIGEST`) integrity | Length-Extension-Safe Dual-Family Combiner |
| `CV-010` | `CRITICAL` | FIPS 204 `ML-DSA-87` signature format (4,627 B sig / 2,592 B pk) & digest binding | NIST FIPS 204 (Category 5) / CNSA 2.0 |
| `CV-011` | `CRITICAL` | FIPS 205 `SLH-DSA-256s` archival signature format (29,792 B sig / 64 B pk) & binding | NIST FIPS 205 (Category 5) |
| `CV-012` | `CRITICAL` | Full-image `SHA3-512` binary Merkle root inclusion proof verification | RFC 6962-Style Merkle Inclusion Proof |

### Family 3: `CJEU_WARRANT_SCOPE` (`CV-013`–`CV-018`)

| Rule ID | Severity | Check | Statutory / Standard Basis |
| :--- | :---: | :--- | :--- |
| `CV-013` | `CRITICAL` | Prior judicial/independent authorization ID & zero-exploit attestation | CJEU Grand Chamber C-548/21 / US 4th Amend |
| `CV-014` | `CRITICAL` | Bounded date & application scope predicate (no blanket wildcards) | EU LED 2016/680 Art. 4(1)(c) / *Riley v. California* |
| `CV-015` | `CRITICAL` | Privileged-contact exclusion filter active (`ATTORNEY_CLIENT`, `MEDICAL`) | ECHR Art. 8 / Legal & Medical Privilege |
| `CV-016` | `CRITICAL` | Out-of-scope M-of-N judicial escrow encryption (`ML-KEM-1024 + AES-256-GCM`) | CJEU C-548/21 / FIPS 203 + SP 800-38D |
| `CV-017` | `CRITICAL` | Zero unauthorized examiner view events on sealed compartments | CJEU C-548/21 Access Auditability |
| `CV-018` | `HIGH` | Full-image bit-exact discovery hash preserved (`Brady` / defense parity) | *Brady v. Maryland* / EU Dir. 2012/13/EU |

### Family 4: `FRE902_EIDAS2_AFU72` (`CV-019`–`CV-024`)

| Rule ID | Severity | Check | Statutory / Standard Basis |
| :--- | :---: | :--- | :--- |
| `CV-019` | `CRITICAL` | `FRE 902(14)` self-authentication qualified-person hash certificate | US Federal Rules of Evidence Rule 902(14) |
| `CV-020` | `CRITICAL` | `eIDAS 2.0` (`ETSI EN 319 422`) Qualified Electronic Seal / Timestamp | Regulation (EU) 2024/1183 / ETSI EN 319 422 |
| `CV-021` | `MEDIUM` | Handset-to-host UTC clock skew (`<= 250 ms` PASS, documented `> 250 ms` WARN) | ISO/IEC 27037 §7.1 / NIST SP 800-86 |
| `CV-022` | `HIGH` | Faraday RF shielding attenuation (`>= 110 dB` SDIP-27 / IEEE-299) | ISO/IEC 27037 / NATO SDIP-27 |
| `CV-023` | `HIGH` | 72-hour AFU inactivity reboot window preservation (`iOS 18.1–26` / `Android 25.14+`) | Lawful AFU Preservation Continuity |
| `CV-024` | `CRITICAL` | `ISO 21043-2` scene-to-lab tamper-evident chain of custody continuity | ISO 21043-2:2018 |

### Family 5: `UKFSR_CFTT_VALIDATION` (`CV-025`–`CV-030`)

| Rule ID | Severity | Check | Statutory / Standard Basis |
| :--- | :---: | :--- | :--- |
| `CV-025` | `CRITICAL` | `UK FSR Code v2 §97.4` parser-version & OS-build exact match (no stale post-patch validation) | UK FSR Code of Practice v2 §97.4 |
| `CV-026` | `HIGH` | `NIST CFTT v3.3` reference corpus digest & pass rate present | NIST CFTT v3.3 / Federated Testing |
| `CV-027` | `HIGH` | `UK FSR §31.3` statutory compliance declaration signed | UK FSR Act 2021 & Code v2 §31.3 |
| `CV-028` | `HIGH` | `ISO/IEC 17025` accredited laboratory identifier & unexpired validity | ISO/IEC 17025:2017 |
| `CV-029` | `MEDIUM` | Android Project Mainline / iOS `SEGB v1/v2` schema version pinned | Schema Drift Mitigation |
| `CV-030` | `HIGH` | Deterministic dual-run parser reproducibility hash valid | *Daubert* Testability / ISO/IEC 17025 §7.2.2 |

### Family 6: `ISO21043_TROJAN_C2PA_AI` (`CV-031`–`CV-036`)

| Rule ID | Severity | Check | Statutory / Standard Basis |
| :--- | :---: | :--- | :--- |
| `CV-031` | `CRITICAL` | `ISO 21043-4` competing-hypothesis Bayesian Likelihood Ratio (`H_user` vs `H_implant`) | ISO 21043-4:2025 Evaluative Reporting |
| `CV-032` | `HIGH` | `SENTINEL-360` MVT / StrongBox / `Shutdown.log` integrity telemetry attached | Endpoint Integrity & Trojan-Defense Audit |
| `CV-033` | `CRITICAL` | Mandatory `ISO 21043-5` limitation statement (absence of artifact != non-occurrence) | ISO 21043-5:2025 Reporting Limitations |
| `CV-034` | `CRITICAL` | `VERITAS` `C2PA 2.1` + camera PRNU / audio spectral authenticity verdict | C2PA 2.1 / Deepfake & Media Authenticity |
| `CV-035` | `HIGH` | `EU AI Act Annex III` & Dutch Judicial AI inline source-citation completeness | Regulation (EU) 2024/1689 Annex III / Rechtspraak |
| `CV-036` | `CRITICAL` | Strict separation of investigative AI leads from evaluative court proof | ISO 21043-4 §5 / ECHR Art. 6 Fair Trial |

---

## Programmatic ESM API

```js
import {
  CASE_VERIFY_RULES,
  computeDualDigest,
  verifyCaseBundle,
  createSampleValidBundle,
  createSampleTamperedBundle,
  formatSarif,
  formatTextReport,
} from '@syzygy-pqc/case-verify';

const bundle = createSampleValidBundle('EU');
const digests = computeDualDigest(bundle);
const report = verifyCaseBundle(bundle, { strict: true });

console.log(report.verdict); // "ADMISSIBLE_VERIFIED"
console.log(report.passedCount, '/', report.totalRules); // 36 / 36
console.log(digests.dualCombiner);

const sarifDoc = formatSarif(report, 'exhibit-eu.case.json');
console.log(formatTextReport(report));
```

---

## GitHub Actions & SARIF 2.1.0 Code Scanning

```yaml
name: Verify Courtroom Evidence Bundle

on:
  push:
  pull_request:

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '22'
      - name: Verify UCO/CASE 1.3+ Evidence Bundle
        uses: arrowv14342492abdoul-ship-it/syzygy-case-verify@v1
        with:
          bundle: ./exhibits/exhibit-eu.case.json
          strict: 'true'
          sarif-output: syzygy-case-verify.sarif
      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: syzygy-case-verify.sarif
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
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, SARIF / CycloneDX CBOM | **€0 Forever** | `yarn add @syzygy-pqc/case-verify` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €349/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=case-verify&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Enterprise Suite (`SYZ-EVIDENTIA-OS DFIR`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=case-verify&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/dual-pqc-sign`) | **Micro-metered** | [`dual-pqc-sign`](https://syzygy-pqc.eu/api/x402/invoke/dual-pqc-sign) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->

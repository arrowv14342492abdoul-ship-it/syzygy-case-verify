/**
 * @fileoverview 36 deterministic courtroom evidence verification rules (CV-001 through CV-036)
 * across 6 statutory audit families for @syzygy-pqc/case-verify v1.1.0.
 *
 * Strictly lawful, warrant/consent-authorized, zero-exploit, court-admissible DFIR verification only.
 * Node.js (>= 22) ESM with 1 audited PQC dependency (`@noble/post-quantum` for real FIPS 204/205 verification).
 *
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

export const PACKAGE_NAME = '@syzygy-pqc/case-verify';
export const PACKAGE_VERSION = '1.1.0';
export const PACKAGE_AUTHOR =
  'Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity)';
export const REPO_URL =
  'https://github.com/arrowv14342492abdoul-ship-it/syzygy-case-verify';

export const DUAL_HASH_DOMAIN_SEPARATOR = 'SYZYGY-CASE-VERIFY-V1:DUAL-DIGEST';
export const ML_DSA_87_SIGNATURE_BYTES = 4627;
export const ML_DSA_87_PUBLIC_KEY_BYTES = 2592;
export const SLH_DSA_256S_SIGNATURE_BYTES = 29792;
export const SLH_DSA_256S_PUBLIC_KEY_BYTES = 64;

/**
 * Six canonical statutory audit families (6 deterministic rules per family = 36 total).
 */
export const RULE_FAMILIES = Object.freeze([
  'UCO_CASE_PROVENANCE',
  'DUAL_PQC_CRYPTO_SEAL',
  'CJEU_WARRANT_SCOPE',
  'FRE902_EIDAS2_AFU72',
  'UKFSR_CFTT_VALIDATION',
  'ISO21043_TROJAN_C2PA_AI',
]);

/**
 * Human-readable metadata for each statutory audit family.
 */
export const RULE_FAMILY_METADATA = Object.freeze({
  UCO_CASE_PROVENANCE: {
    id: 'UCO_CASE_PROVENANCE',
    label: 'UCO/CASE 1.3+ Graph & Provenance Lineage',
    ruleRange: 'CV-001..CV-006',
  },
  DUAL_PQC_CRYPTO_SEAL: {
    id: 'DUAL_PQC_CRYPTO_SEAL',
    label: 'Dual-PQC Cryptographic Seal & Merkle Proof',
    ruleRange: 'CV-007..CV-012',
  },
  CJEU_WARRANT_SCOPE: {
    id: 'CJEU_WARRANT_SCOPE',
    label: 'CJEU C-548/21 & 4th Amendment Warrant Scope',
    ruleRange: 'CV-013..CV-018',
  },
  FRE902_EIDAS2_AFU72: {
    id: 'FRE902_EIDAS2_AFU72',
    label: 'FRE 902(14), eIDAS 2.0 & 72h AFU Preservation',
    ruleRange: 'CV-019..CV-024',
  },
  UKFSR_CFTT_VALIDATION: {
    id: 'UKFSR_CFTT_VALIDATION',
    label: 'UK FSR Code v2 §97.4, NIST CFTT v3.3 & ISO 17025',
    ruleRange: 'CV-025..CV-030',
  },
  ISO21043_TROJAN_C2PA_AI: {
    id: 'ISO21043_TROJAN_C2PA_AI',
    label: 'ISO 21043-4/5, SENTINEL-360, C2PA 2.1 & EU AI Act',
    ruleRange: 'CV-031..CV-036',
  },
});

/**
 * Complete catalog of 36 deterministic courtroom evidence verification rules (CV-001..CV-036).
 */
export const CASE_VERIFY_RULES = Object.freeze([
  // =========================================================================
  // Family 1: UCO_CASE_PROVENANCE (CV-001..CV-006)
  // =========================================================================
  Object.freeze({
    id: 'CV-001',
    family: 'UCO_CASE_PROVENANCE',
    title: 'UCO/CASE 1.3+ JSON-LD @context Validation',
    severity: 'CRITICAL',
    statutoryBasis: 'CASE 1.3.0 / UCO 1.3.0 (Linux Foundation Cyber Domain Ontology)',
    description:
      'Verifies the evidence bundle declares valid UCO and CASE 1.3+ JSON-LD @context IRIs, ontology version >= 1.3.0, and a structured @graph array.',
    remediation:
      'Include standard CASE 1.3+ and UCO 1.3+ IRIs in @context, pin caseVersion and ucoVersion >= 1.3.0, and populate @graph with typed forensic nodes.',
    tags: ['uco', 'case-1.3', 'json-ld', 'provenance'],
  }),
  Object.freeze({
    id: 'CV-002',
    family: 'UCO_CASE_PROVENANCE',
    title: 'UUID Graph Reference Integrity',
    severity: 'CRITICAL',
    statutoryBasis: 'UCO 1.3.0 Core Identity & Graph Referential Integrity (RFC 4122)',
    description:
      'Verifies every @graph node holds a unique RFC 4122 UUID-backed @id URI and that all cross-node references (object, result, performer, instrument, provenanceRecord, parentAction) resolve with zero dangling edges.',
    remediation:
      'Assign unique RFC 4122 UUID @id identifiers to all @graph nodes and resolve every cross-referenced URI to an existing node in @graph.',
    tags: ['uco', 'uuid', 'graph-integrity', 'provenance'],
  }),
  Object.freeze({
    id: 'CV-003',
    family: 'UCO_CASE_PROVENANCE',
    title: 'InvestigativeAction Temporal Monotonicity',
    severity: 'CRITICAL',
    statutoryBasis: 'CASE 1.3.0 InvestigativeAction Chronology / ISO/IEC 27037',
    description:
      'Verifies every case-investigation:InvestigativeAction has valid ISO-8601 UTC startTime <= endTime and that sequential/chained investigative actions progress monotonically without timeline reversals.',
    remediation:
      'Record UTC ISO-8601 startTime and endTime on every InvestigativeAction and validate strict chronological ordering across chained custody and extraction actions.',
    tags: ['case-1.3', 'timeline', 'monotonicity', 'iso-27037'],
  }),
  Object.freeze({
    id: 'CV-004',
    family: 'UCO_CASE_PROVENANCE',
    title: 'Examiner & Forensic Instrument Identity Binding',
    severity: 'HIGH',
    statutoryBasis: 'CASE 1.3.0 Performer/Instrument Provenance / ISO/IEC 17025 §6.2 & §6.4',
    description:
      'Verifies every InvestigativeAction explicitly binds to a resolved uco-identity:Person examiner record (name, accreditation/badge ID, organization) and a resolved uco-tool:Tool forensic instrument record (vendor, name, version).',
    remediation:
      'Bind each InvestigativeAction to a valid uco-identity:Person performer node and uco-tool:Tool instrument node containing exact examiner credentials and tool version.',
    tags: ['case-1.3', 'examiner', 'instrument', 'iso-17025'],
  }),
  Object.freeze({
    id: 'CV-005',
    family: 'UCO_CASE_PROVENANCE',
    title: 'Artifact Provenance Lineage Continuity',
    severity: 'HIGH',
    statutoryBasis: 'CASE 1.3.0 ProvenanceRecord / ISO 21043-2 Exhibit Lineage',
    description:
      'Verifies every digital observable artifact in @graph is traceable to at least one case-investigation:ProvenanceRecord carrying an exhibitNumber and unbroken custody lineage.',
    remediation:
      'Link every observable evidence node to a case-investigation:ProvenanceRecord containing exhibitNumber and complete collection-to-sealing lineage.',
    tags: ['case-1.3', 'provenance-record', 'chain-of-custody'],
  }),
  Object.freeze({
    id: 'CV-006',
    family: 'UCO_CASE_PROVENANCE',
    title: 'Canonical JSON Serialization Determinism',
    severity: 'MEDIUM',
    statutoryBasis: 'RFC 8785 JSON Canonicalization Scheme / Deterministic Forensic Hashing',
    description:
      'Verifies the bundle declares a deterministic canonical serialization profile (e.g., RFC8785-JCS or SYZYGY-SORTED-KEYS-UTF8-V1) and produces bit-exact idempotent canonical UTF-8 JSON with no non-finite numbers.',
    remediation:
      'Declare canonicalSerialization profile in bundle metadata and serialize payloads with lexicographically sorted keys and strictly finite JSON values prior to hashing.',
    tags: ['rfc-8785', 'canonical-json', 'determinism'],
  }),

  // =========================================================================
  // Family 2: DUAL_PQC_CRYPTO_SEAL (CV-007..CV-012)
  // =========================================================================
  Object.freeze({
    id: 'CV-007',
    family: 'DUAL_PQC_CRYPTO_SEAL',
    title: 'SHA-512 Digest Recomputation Match',
    severity: 'CRITICAL',
    statutoryBasis: 'NIST FIPS 180-4 SHA-512 / CNSA 2.0+ MAX Cryptographic Integrity',
    description:
      'Recomputes SHA-512 over the canonical sorted-key JSON payload (excluding signatures and verificationReceipt) and verifies timing-safe equality with signatures.digests.sha512.',
    remediation:
      'Reject tampered bundle immediately or re-seal an unaltered authoritative acquisition with recomputed SHA-512 over canonical JSON.',
    tags: ['sha-512', 'fips-180-4', 'integrity', 'pqc-seal'],
  }),
  Object.freeze({
    id: 'CV-008',
    family: 'DUAL_PQC_CRYPTO_SEAL',
    title: 'SHA3-512 Digest Recomputation Match',
    severity: 'CRITICAL',
    statutoryBasis: 'NIST FIPS 202 SHA3-512 (Keccak Sponge) / Hash Family Diversity',
    description:
      'Recomputes SHA3-512 over the canonical sorted-key JSON payload (excluding signatures and verificationReceipt) and verifies timing-safe equality with signatures.digests.sha3_512.',
    remediation:
      'Reject tampered bundle immediately or re-seal an unaltered acquisition with recomputed FIPS 202 SHA3-512 over canonical JSON.',
    tags: ['sha3-512', 'fips-202', 'integrity', 'pqc-seal'],
  }),
  Object.freeze({
    id: 'CV-009',
    family: 'DUAL_PQC_CRYPTO_SEAL',
    title: 'Dual-Hash Domain Combiner Integrity (SHA-512 || SHA3-512)',
    severity: 'CRITICAL',
    statutoryBasis: 'Length-Extension-Safe Dual-Family Hash Combiner (SHA3-512 Outer Sponge)',
    description:
      'Recomputes SHA3-512(SYZYGY-CASE-VERIFY-V1:DUAL-DIGEST: || SHA-512 || : || SHA3-512) and verifies exact domain-separator and timing-safe combiner match.',
    remediation:
      'Bind both SHA-512 and SHA3-512 digests using the domain-separated SHA3-512 outer sponge combiner (SYZYGY-CASE-VERIFY-V1:DUAL-DIGEST) prior to PQC signing.',
    tags: ['dual-hash', 'domain-separation', 'pqc-seal'],
  }),
  Object.freeze({
    id: 'CV-010',
    family: 'DUAL_PQC_CRYPTO_SEAL',
    title: 'FIPS 204 ML-DSA-87 Cryptographic Signature Verification (4,627 B)',
    severity: 'CRITICAL',
    statutoryBasis: 'NIST FIPS 204 (ML-DSA-87, Security Category 5) / NSA CNSA 2.0',
    description:
      'Cryptographically verifies the FIPS 204 ML-DSA-87 signature (4,627 B sig / 2,592 B pk) over the recomputed dual-hash combiner using @noble/post-quantum alongside SHA3-512 key/signature fingerprints.',
    remediation:
      'Sign the recomputed dual-hash combiner with a valid FIPS 204 ML-DSA-87 Category 5 keypair producing a mathematically valid 4,627-byte signature and 2,592-byte public key.',
    tags: ['fips-204', 'ml-dsa-87', 'cnsa-2.0', 'pqc-signature'],
  }),
  Object.freeze({
    id: 'CV-011',
    family: 'DUAL_PQC_CRYPTO_SEAL',
    title: 'FIPS 205 SLH-DSA-256s Cryptographic Signature Verification (29,792 B)',
    severity: 'CRITICAL',
    statutoryBasis: 'NIST FIPS 205 (SLH-DSA-256s, Security Category 5) / Hash-Based Archival Seal',
    description:
      'Cryptographically verifies the FIPS 205 SLH-DSA-256s (SHAKE-256s or SHA2-256s) stateless hash-based signature (29,792 B sig / 64 B pk) over the recomputed dual-hash combiner using @noble/post-quantum.',
    remediation:
      'Co-sign the recomputed dual-hash combiner with a valid FIPS 205 SLH-DSA-256s stateless hash-based keypair producing a mathematically valid 29,792-byte signature and 64-byte public key.',
    tags: ['fips-205', 'slh-dsa-256s', 'pqc-signature', 'long-term-archival'],
  }),
  Object.freeze({
    id: 'CV-012',
    family: 'DUAL_PQC_CRYPTO_SEAL',
    title: 'RFC 6962 Full-Image SHA3-512 Merkle Root Inclusion Proof',
    severity: 'CRITICAL',
    statutoryBasis: 'RFC 6962 (0x00/0x01 Domain Separation) SHA3-512 Binary Merkle Inclusion Proof',
    description:
      'Verifies the SHA3-512 binary Merkle inclusion proof using RFC 6962 0x00 (leaf) / 0x01 (internal node) domain separation and deterministic (leafIndex, treeSize) bit-position verification resolving to both signatures.merkleProof.rootHash and evidenceManifest.merkleRoot.',
    remediation:
      'Recompute the RFC 6962 0x00/0x01 domain-separated SHA3-512 Merkle tree over all acquisition chunks and attach a valid (leafIndex, treeSize)-consistent auditPath resolving to evidenceManifest.merkleRoot.',
    tags: ['merkle-tree', 'rfc-6962', 'inclusion-proof', 'sha3-512', 'integrity'],
  }),

  // =========================================================================
  // Family 3: CJEU_WARRANT_SCOPE (CV-013..CV-018)
  // =========================================================================
  Object.freeze({
    id: 'CV-013',
    family: 'CJEU_WARRANT_SCOPE',
    title: 'Prior Judicial or Independent Authorization ID (CJEU C-548/21 / 4th Amend)',
    severity: 'CRITICAL',
    statutoryBasis: 'CJEU Grand Chamber C-548/21 (4 Oct 2024) / US 4th Amendment / EU LED 2016/680',
    description:
      'Verifies lawful acquisition occurred under an explicit prior judicial warrant, independent administrative authorization, or documented informed written consent within its validity window, with zero unauthorized or exploit-based access modes.',
    remediation:
      'Record the prior judicial authorization ID, issuing court/independent authority (or documented owner consent), validity timestamps, and confirm acquisition occurred strictly within the authorized window.',
    tags: ['cjeu-c-548-21', 'fourth-amendment', 'warrant', 'lawful-authority'],
  }),
  Object.freeze({
    id: 'CV-014',
    family: 'CJEU_WARRANT_SCOPE',
    title: 'Bounded Date & Application Scope Predicate (LED Art. 4(1)(c))',
    severity: 'CRITICAL',
    statutoryBasis: 'EU Directive 2016/680 Art. 4(1)(c) / US 4th Amendment Particularity (Riley v. California)',
    description:
      'Verifies the lawful scope predicate enforces explicit bounded UTC start/end dates and enumerated allowed applications or artifact categories without blanket wildcard access.',
    remediation:
      'Define bounded dateRangeStartUtc < dateRangeEndUtc and an explicit non-wildcard allowedApplications / allowedArtifactCategories list enforced prior to examiner review.',
    tags: ['data-minimization', 'particularity', 'scope-predicate', 'cjeu-c-548-21'],
  }),
  Object.freeze({
    id: 'CV-015',
    family: 'CJEU_WARRANT_SCOPE',
    title: 'Privileged-Contact Exclusion Filter Active (Attorney-Client / Medical)',
    severity: 'CRITICAL',
    statutoryBasis: 'ECHR Art. 8 Legal Professional Privilege / US Attorney-Client & Medical Privilege',
    description:
      'Verifies an active privileged-contact exclusion filter covers at minimum ATTORNEY_CLIENT and MEDICAL categories, records its rule-set digest, and confirms zero privileged items were exposed to case examiners.',
    remediation:
      'Enable pre-review taint-team or automated privileged-contact quarantine covering attorney-client and medical communications before examiner inspection.',
    tags: ['privilege-filter', 'attorney-client', 'medical-privilege', 'taint-team'],
  }),
  Object.freeze({
    id: 'CV-016',
    family: 'CJEU_WARRANT_SCOPE',
    title: 'Out-of-Scope M-of-N Judicial Escrow Encryption (ML-KEM-1024 + AES-256-GCM)',
    severity: 'CRITICAL',
    statutoryBasis: 'CJEU C-548/21 Proportionality / NIST FIPS 203 ML-KEM-1024 + SP 800-38D AES-256-GCM',
    description:
      'Verifies out-of-scope and quarantined compartments are sealed using post-quantum ML-KEM-1024 key encapsulation paired with AES-256-GCM under an M-of-N threshold judicial escrow quorum (M >= 2, N >= M).',
    remediation:
      'Encrypt all out-of-scope acquired compartments with ML-KEM-1024 + AES-256-GCM under an M-of-N (M >= 2) judicial/independent escrow quorum and record custodian identities and sealed digest.',
    tags: ['ml-kem-1024', 'aes-256-gcm', 'judicial-escrow', 'm-of-n'],
  }),
  Object.freeze({
    id: 'CV-017',
    family: 'CJEU_WARRANT_SCOPE',
    title: 'Zero Unauthorized Examiner View Events on Sealed Compartments',
    severity: 'CRITICAL',
    statutoryBasis: 'CJEU C-548/21 Access Auditability / Exclusionary Rule Safeguard',
    description:
      'Audits the judicial escrow access log to verify zero unauthorized examiner view events occurred against OUT_OF_SCOPE_SEALED or PRIVILEGED_QUARANTINE compartments without an explicit judicial unsealing order.',
    remediation:
      'Quarantine contaminated review derivative artifacts immediately, notify the supervising magistrate and defense counsel, and remediate access-control enforcement on sealed escrow compartments.',
    tags: ['escrow-audit', 'zero-leak', 'access-control', 'cjeu-c-548-21'],
  }),
  Object.freeze({
    id: 'CV-018',
    family: 'CJEU_WARRANT_SCOPE',
    title: 'Full-Image Bit-Exact Discovery Hash Preserved (Defense Parity)',
    severity: 'HIGH',
    statutoryBasis: 'Brady v. Maryland / Fed. R. Crim. P. 16 / EU Directive 2012/13/EU',
    description:
      'Verifies the bit-exact full-image SHA-512 and SHA3-512 hashes, byte length, and defense discovery parity attestation are preserved so defense counsel can independently verify completeness and request judicial unsealing.',
    remediation:
      'Preserve bit-exact full-image SHA-512 and SHA3-512 hashes alongside byte length in evidenceManifest and enable defenseDiscoveryParityAvailable.',
    tags: ['brady', 'discovery-parity', 'full-image-hash', 'fair-trial'],
  }),

  // =========================================================================
  // Family 4: FRE902_EIDAS2_AFU72 (CV-019..CV-024)
  // =========================================================================
  Object.freeze({
    id: 'CV-019',
    family: 'FRE902_EIDAS2_AFU72',
    title: 'FRE 902(14) Self-Authentication Hash Certificate Present',
    severity: 'CRITICAL',
    statutoryBasis: 'US Federal Rules of Evidence Rule 902(14) (Certified Electronic Device Data)',
    description:
      'Verifies a complete FRE 902(14) qualified-person hash certification is embedded, binding qualified examiner credentials, acquisition process description, and matching SHA-512 / SHA3-512 evidence digest.',
    remediation:
      'Attach a signed FRE 902(14) certification naming the qualified person, technical credentials, acquisition methodology, UTC signature timestamp, and matching SHA-512 evidence digest.',
    tags: ['fre-902-14', 'self-authentication', 'us-evidence'],
  }),
  Object.freeze({
    id: 'CV-020',
    family: 'FRE902_EIDAS2_AFU72',
    title: 'eIDAS 2.0 (ETSI EN 319 422) Qualified Electronic Seal / Timestamp Profile',
    severity: 'CRITICAL',
    statutoryBasis: 'Regulation (EU) 2024/1183 (eIDAS 2.0) / ETSI EN 319 422 QTSP Profile',
    description:
      'Verifies presence of an eIDAS 2.0 Qualified Electronic Seal / Qualified Timestamp attestation conforming to ETSI EN 319 422 with QTSP identifier, serial number, policy OID, UTC timestamp, and >= SHA-384/SHA-512 digest.',
    remediation:
      'Apply an ETSI EN 319 422 compliant eIDAS 2.0 Qualified Electronic Seal and Qualified Timestamp from an EU Trust List QTSP using SHA-512 or SHA3-512.',
    tags: ['eidas-2', 'etsi-en-319-422', 'qtsp', 'qualified-timestamp'],
  }),
  Object.freeze({
    id: 'CV-021',
    family: 'FRE902_EIDAS2_AFU72',
    title: 'Handset-to-Host UTC Clock-Skew Recorded & Bounded (<= 250 ms or Documented)',
    severity: 'MEDIUM',
    statutoryBasis: 'ISO/IEC 27037 §7.1 / NIST SP 800-86 Forensic Time Synchronization',
    description:
      'Verifies handset-to-host UTC clock skew against a Stratum-1/NTS/GPSDO reference is measured and <= 250 ms (PASS), emits an advisory warning if > 250 ms with documented timeline offset calibration (WARN), and fails if unmeasured or > 250 ms without documentation (FAIL).',
    remediation:
      'Measure handset-to-host UTC clock skew against an authoritative Stratum-1/NTS time source during intake; if skew exceeds 250 ms, document the calibration offset and apply it consistently across timelines.',
    tags: ['clock-skew', 'time-sync', 'iso-27037', 'timeline'],
  }),
  Object.freeze({
    id: 'CV-022',
    family: 'FRE902_EIDAS2_AFU72',
    title: 'Faraday RF Shielding Attenuation (>= 110 dB SDIP-27)',
    severity: 'HIGH',
    statutoryBasis: 'ISO/IEC 27037 RF Network Isolation / NATO SDIP-27 / EN 50147-1',
    description:
      'Verifies seized mobile hardware was isolated in a verified Faraday enclosure providing >= 110 dB RF attenuation (SDIP-27 / IEEE-299) blocking cellular, Wi-Fi, BLE, and remote MDM wipe signals.',
    remediation:
      'Isolate seized mobile devices immediately inside a verified >= 110 dB SDIP-27 Faraday bag/chamber and record attenuation verification telemetry.',
    tags: ['faraday', 'rf-shielding', 'sdip-27', 'preservation'],
  }),
  Object.freeze({
    id: 'CV-023',
    family: 'FRE902_EIDAS2_AFU72',
    title: '72-Hour AFU Inactivity Reboot Preservation Continuity (iOS 18.1–26 / Android 25.14+)',
    severity: 'HIGH',
    statutoryBasis: 'iOS 18.1–26 & Android Play Services 25.14+ 72h AFU Inactivity Reboot Preservation Protocol',
    description:
      'Verifies lawful preservation continuity within the 72-hour AFU inactivity reboot window (strictly lawful transport, charging, and warrant/consent handover with zero exploit tooling), or documented BFU lawful scope when seized in BFU state.',
    remediation:
      'Log seizure lock state (AFU/BFU/CONSENT_UNLOCKED), OS family, elapsed hours (< 72h for AFU), and lawful preservation actions without any exploit or unauthorized access methods.',
    tags: ['afu-72h', 'ios-26', 'android-25.14', 'preservation'],
  }),
  Object.freeze({
    id: 'CV-024',
    family: 'FRE902_EIDAS2_AFU72',
    title: 'ISO 21043-2 Scene-to-Lab Chain of Custody Continuity',
    severity: 'CRITICAL',
    statutoryBasis: 'ISO 21043-2:2018 Forensic Sciences — Recognition, Recording, Collecting, Transport & Storage',
    description:
      'Verifies an unbroken, chronologically monotonic ISO 21043-2 chain-of-custody ledger (>= 2 custody events from seizure through lab intake/sealing) with verified tamper-evident bag seal continuity.',
    remediation:
      'Record every physical custody handoff from seizure through transport and lab intake with custodian IDs, monotonic UTC timestamps, and continuous tamper-evident bag seal IDs.',
    tags: ['iso-21043-2', 'chain-of-custody', 'tamper-evident-seal'],
  }),

  // =========================================================================
  // Family 5: UKFSR_CFTT_VALIDATION (CV-025..CV-030)
  // =========================================================================
  Object.freeze({
    id: 'CV-025',
    family: 'UKFSR_CFTT_VALIDATION',
    title: 'UK FSR Code v2 Section 97.4 Parser-Version & OS-Build Exact Match',
    severity: 'CRITICAL',
    statutoryBasis: 'UK Forensic Science Regulator Code of Practice v2 §97.4 (Validation Currency)',
    description:
      'Verifies exact equality between validated and executed forensic parser versions, exact equality between validated OS build and target device OS build, and completed post-patch revalidation (zero stale post-patch validation).',
    remediation:
      'Re-validate the exact forensic parser version against the target OS build after any OS security patch or tool update per UK FSR Code v2 §97.4 before relying on parsed artifacts in court.',
    tags: ['uk-fsr', 'section-97.4', 'tool-validation', 'os-build-match'],
  }),
  Object.freeze({
    id: 'CV-026',
    family: 'UKFSR_CFTT_VALIDATION',
    title: 'NIST CFTT v3.3 Reference Corpus Digest Present',
    severity: 'HIGH',
    statutoryBasis: 'NIST Computer Forensics Tool Testing (CFTT) v3.3 / Federated Testing',
    description:
      'Verifies the acquisition/parsing pipeline cites a NIST CFTT >= v3.3 reference corpus identifier, 128-hex SHA-512 reference corpus digest, and >= 99.0% validated pass rate.',
    remediation:
      'Validate the forensic tool against a NIST CFTT v3.3+ reference corpus and embed the corpus identifier, SHA-512 corpus digest, and verification pass rate.',
    tags: ['nist-cftt', 'cftt-3.3', 'tool-validation'],
  }),
  Object.freeze({
    id: 'CV-027',
    family: 'UKFSR_CFTT_VALIDATION',
    title: 'UK FSR Section 31.3 Statutory Compliance Declaration Present',
    severity: 'HIGH',
    statutoryBasis: 'UK Forensic Science Regulator Act 2021 & Code v2 §31.3 Declaration of Compliance',
    description:
      'Verifies presence of a signed statutory UK FSR §31.3 compliance declaration naming the responsible individual, compliance status (COMPLIANT or documented NON_COMPLIANT_MITIGATED advisory), and signing timestamp.',
    remediation:
      'Attach a signed UK FSR Code v2 §31.3 statutory declaration of compliance identifying the accountable forensic practitioner and any mitigation disclosures.',
    tags: ['uk-fsr', 'section-31.3', 'statutory-declaration'],
  }),
  Object.freeze({
    id: 'CV-028',
    family: 'UKFSR_CFTT_VALIDATION',
    title: 'ISO/IEC 17025 Accredited Laboratory Identifier Present',
    severity: 'HIGH',
    statutoryBasis: 'ISO/IEC 17025:2017 Testing & Calibration Laboratory Competence',
    description:
      'Verifies the performing forensic laboratory declares its accreditation body (e.g., RvA, UKAS, ANAB, DAkkS), accreditation certificate number, digital forensics scope coverage, and non-expired accreditation validity.',
    remediation:
      'Embed active ISO/IEC 17025 laboratory accreditation metadata (accreditationBody, accreditationNumber, digital forensics scope, and unexpired validUntilUtc).',
    tags: ['iso-17025', 'accreditation', 'laboratory-competence'],
  }),
  Object.freeze({
    id: 'CV-029',
    family: 'UKFSR_CFTT_VALIDATION',
    title: 'Android Project Mainline / iOS SEGB v1/v2 Schema Version Pinned',
    severity: 'MEDIUM',
    statutoryBasis: 'Schema Drift Mitigation (Android Project Mainline APEX / Apple Biome SEGB v1/v2)',
    description:
      'Verifies explicit pinning of the parsed OS artifact schema family (Android Project Mainline / iOS SEGB v1 or v2), pinned schema version, SHA-512 schema digest, and deterministic unknown-field preservation policy.',
    remediation:
      'Pin exact Android Project Mainline APEX or Apple iOS SEGB v1/v2 schema versions with SHA-512 schema digests and preserve raw unknown fields rather than silently dropping them.',
    tags: ['android-mainline', 'ios-segb', 'schema-pinning'],
  }),
  Object.freeze({
    id: 'CV-030',
    family: 'UKFSR_CFTT_VALIDATION',
    title: 'Deterministic Parser Reproducibility Hash Valid',
    severity: 'HIGH',
    statutoryBasis: 'Daubert Testability & Reproducibility / ISO/IEC 17025 §7.2.2',
    description:
      'Verifies dual independent parser execution runs produced bit-exact identical SHA-512 output digests alongside a pinned deterministic parser build digest.',
    remediation:
      'Execute independent dual verification parses against the forensic image and verify bit-exact SHA-512 equality across both runs before bundle sealing.',
    tags: ['reproducibility', 'daubert', 'deterministic-parsing'],
  }),

  // =========================================================================
  // Family 6: ISO21043_TROJAN_C2PA_AI (CV-031..CV-036)
  // =========================================================================
  Object.freeze({
    id: 'CV-031',
    family: 'ISO21043_TROJAN_C2PA_AI',
    title: 'ISO 21043-4 Explicit Competing-Hypothesis Bayesian Likelihood Ratio (H_user vs H_implant)',
    severity: 'CRITICAL',
    statutoryBasis: 'ISO 21043-4:2025 Forensic Sciences — Part 4: Interpretation (Evaluative Reporting)',
    description:
      'Verifies explicit competing propositions (H_user vs H_implant), bounded conditional probabilities, mathematically consistent Likelihood Ratio LR = P(E|H_user)/P(E|H_implant), and calibrated verbal scale reporting.',
    remediation:
      'Formulate explicit competing hypotheses (H_user vs H_implant) and compute a transparent, mathematically consistent Bayesian Likelihood Ratio per ISO 21043-4.',
    tags: ['iso-21043-4', 'bayesian-lr', 'evaluative-reporting', 'trojan-defense'],
  }),
  Object.freeze({
    id: 'CV-032',
    family: 'ISO21043_TROJAN_C2PA_AI',
    title: 'SENTINEL-360 MVT / StrongBox / Shutdown.log Forensic Integrity Telemetry Attached',
    severity: 'HIGH',
    statutoryBasis: 'Trojan-Defense Refutation & Endpoint Integrity Telemetry (MVT / StrongBox / Shutdown.log)',
    description:
      'Verifies attached SENTINEL-360 MVT IoC scan and hardware-backed boot/runtime integrity telemetry (iOS SEP/Shutdown.log or Android StrongBox/KeyMint), and requires explicit H_implant reconciliation if any spyware indicators are detected.',
    remediation:
      'Attach signed SENTINEL-360 MVT and StrongBox/Shutdown.log integrity telemetry; if any spyware indicators are detected, explicitly reconcile them under H_implant before court submission.',
    tags: ['sentinel-360', 'mvt', 'strongbox', 'shutdown-log', 'trojan-defense'],
  }),
  Object.freeze({
    id: 'CV-033',
    family: 'ISO21043_TROJAN_C2PA_AI',
    title: 'Mandatory ISO 21043-5 Limitation Statement Present',
    severity: 'CRITICAL',
    statutoryBasis: 'ISO 21043-5:2025 Forensic Sciences — Part 5: Reporting (Mandatory Limitations)',
    description:
      'Verifies a mandatory ISO 21043-5 limitation statement is present explicitly stating that the absence of an expected artifact does not prove non-occurrence, accompanied by enumerated technical scope limitations.',
    remediation:
      'Include an explicit ISO 21043-5 limitation statement confirming that absence of a forensic artifact does not prove non-occurrence, together with all technical and temporal scope limitations.',
    tags: ['iso-21043-5', 'limitations', 'reporting', 'epistemic-hygiene'],
  }),
  Object.freeze({
    id: 'CV-034',
    family: 'ISO21043_TROJAN_C2PA_AI',
    title: 'VERITAS C2PA 2.1 + Camera PRNU / Audio Spectral Authenticity Verdict Attached',
    severity: 'CRITICAL',
    statutoryBasis: 'C2PA 2.1 Content Credentials / VERITAS Media & Deepfake Authenticity Protocol',
    description:
      'Verifies attached VERITAS C2PA >= 2.1 provenance manifest plus camera sensor PRNU and audio spectral authenticity verdicts, rejecting bundles flagged as synthetic, deepfaked, tampered, or unverified.',
    remediation:
      'Run VERITAS C2PA 2.1 manifest validation, camera PRNU sensor matching, and audio spectral verification on all audiovisual exhibits; quarantine and disclose any synthetic or tampered media.',
    tags: ['veritas', 'c2pa-2.1', 'prnu', 'deepfake-detection', 'media-authenticity'],
  }),
  Object.freeze({
    id: 'CV-035',
    family: 'ISO21043_TROJAN_C2PA_AI',
    title: 'EU AI Act Annex III & Dutch Judicial AI Inline Source-Citation Completeness',
    severity: 'HIGH',
    statutoryBasis: 'Regulation (EU) 2024/1689 (EU AI Act Annex III §6 & §8) / Rechtspraak Dutch Judicial AI Guidelines',
    description:
      'Verifies that whenever AI-assisted triage/analysis was used, EU AI Act Annex III human oversight is documented, model identity/version is logged, and 100% of AI-assisted leads include verified inline source citations pointing to @graph evidence nodes.',
    remediation:
      'Attach explicit inline source citations (referencing @graph artifact IDs and locators) and human-reviewer verification to every AI-assisted lead, or attest manual non-AI analysis.',
    tags: ['eu-ai-act', 'annex-iii', 'dutch-judicial-ai', 'citations'],
  }),
  Object.freeze({
    id: 'CV-036',
    family: 'ISO21043_TROJAN_C2PA_AI',
    title: 'Strict Separation of Investigative Leads from Evaluative Court Proof',
    severity: 'CRITICAL',
    statutoryBasis: 'ISO 21043-4 §5 (Investigative vs Evaluative Modes) / ECHR Art. 6 Fair Trial / Daubert',
    description:
      'Verifies strict architectural and evidentiary separation ensuring probabilistic AI-assisted investigative leads are never promoted directly to substantive court proof without independent deterministic forensic verification.',
    remediation:
      'Mark all AI-assisted outputs strictly as INVESTIGATIVE_LEAD_ONLY, exclude them from direct evidentiary weight, and ensure courtExhibits cite only independently verified deterministic artifacts.',
    tags: ['iso-21043-4', 'lead-proof-separation', 'fair-trial', 'ai-governance'],
  }),
]);

/**
 * Look up a rule definition by its ID (e.g., "CV-007").
 * @param {string} ruleId
 * @returns {object | undefined}
 */
export function getRuleById(ruleId) {
  return CASE_VERIFY_RULES.find((r) => r.id === ruleId);
}

/**
 * List all rules belonging to a specific statutory audit family (or all 36 if omitted).
 * @param {string} [family]
 * @returns {readonly object[]}
 */
export function listRulesByFamily(family) {
  if (!family) return CASE_VERIFY_RULES;
  return CASE_VERIFY_RULES.filter((r) => r.family === family);
}

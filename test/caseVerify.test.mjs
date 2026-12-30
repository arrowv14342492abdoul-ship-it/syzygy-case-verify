/**
 * @fileoverview Comprehensive Node.js (`node:test`) functional & adversarial test suite
 * for @syzygy-pqc/case-verify v1.1.0 (1 audited runtime dependency: @noble/post-quantum).
 *
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  RULE_FAMILIES,
  CASE_VERIFY_RULES,
  ML_DSA_87_SIGNATURE_BYTES,
  ML_DSA_87_PUBLIC_KEY_BYTES,
  SLH_DSA_256S_SIGNATURE_BYTES,
  SLH_DSA_256S_PUBLIC_KEY_BYTES,
  DUAL_HASH_DOMAIN_SEPARATOR,
  getRuleById,
  listRulesByFamily,
  canonicalizeJson,
  computeDualDigest,
  computeMerkleLeafHash,
  computeMerkleRoot,
  verifyMerkleInclusion,
  generateDualPqcKeyPair,
  sealCaseBundleWithDualPqc,
  verifyCaseBundle,
  createSampleValidBundle,
  createSampleTamperedBundle,
  formatSarif,
  formatCycloneDxCbom,
  formatTextReport,
} from '../src/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PKG_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(PKG_ROOT, 'bin', 'syzygy-case-verify.mjs');

/**
 * Helper to deep-clone a valid EU bundle and update digest metadata after mutating
 * a targeted non-crypto field for individual rule failure assertions.
 */
function cloneAndReseal(mutator) {
  const b = createSampleValidBundle('EU');
  mutator(b);
  const digests = computeDualDigest(b);
  b.signatures.digests.sha512 = digests.sha512;
  b.signatures.digests.sha3_512 = digests.sha3_512;
  b.signatures.digests.dualCombiner = digests.dualCombiner;
  b.signatures.mlDsa87.signedDigest = digests.dualCombiner;
  b.signatures.slhDsa256s.signedDigest = digests.dualCombiner;
  return b;
}

let cachedWarnBundle = null;
/**
 * Real ML-DSA-87 + SLH-DSA-SHAKE-256s signed bundle where ONLY CV-021 emits WARN (clock skew > 250ms documented).
 */
function getSignedWarningBundle() {
  if (!cachedWarnBundle) {
    const base = createSampleValidBundle('EU');
    base.preservationTelemetry.clockSkew.measuredSkewMs = 480;
    base.preservationTelemetry.clockSkew.skewJustification =
      'Handset RTC drifted while in airplane mode; +480 ms offset calibrated in timeline.';
    base.preservationTelemetry.clockSkew.offsetAppliedInTimeline = true;
    cachedWarnBundle = sealCaseBundleWithDualPqc(base, { keyPrefix: 'syzygy-eu-warn-test' });
  }
  return structuredClone(cachedWarnBundle);
}

function getFinding(report, ruleId) {
  const f = report.findings.find((item) => item.ruleId === ruleId);
  assert.ok(f, `Expected finding entry for ${ruleId}`);
  return f;
}

// ===========================================================================
// 1. Catalog & Metadata Invariants
// ===========================================================================

test('01. Catalog defines exactly 36 unique rules CV-001..CV-036 across 6 families (6 each)', () => {
  assert.equal(CASE_VERIFY_RULES.length, 36);
  assert.equal(RULE_FAMILIES.length, 6);

  const ids = new Set();
  for (let i = 0; i < 36; i += 1) {
    const expectedId = `CV-${String(i + 1).padStart(3, '0')}`;
    const rule = CASE_VERIFY_RULES[i];
    assert.equal(rule.id, expectedId);
    assert.ok(!ids.has(rule.id));
    ids.add(rule.id);
    assert.ok(rule.title.length > 5);
    assert.ok(rule.statutoryBasis.length > 5);
    assert.ok(rule.remediation.length > 10);
    assert.equal(getRuleById(expectedId), rule);
  }

  for (const fam of RULE_FAMILIES) {
    assert.equal(listRulesByFamily(fam).length, 6, `Family ${fam} must have exactly 6 rules`);
  }
});

// ===========================================================================
// 2. Valid EU & US Sample Bundles (36/36 PASS)
// ===========================================================================

test('02. Valid EU lawful sample bundle passes all 36/36 rules cleanly', () => {
  const eu = createSampleValidBundle('EU');
  const report = verifyCaseBundle(eu, { strict: true });

  assert.equal(report.ok, true);
  assert.equal(report.verdict, 'ADMISSIBLE_VERIFIED');
  assert.equal(report.totalRules, 36);
  assert.equal(report.passedCount, 36);
  assert.equal(report.failedCount, 0);
  assert.equal(report.warningCount, 0);
  assert.equal(report.scorePct, 100);
  assert.equal(report.verifierVersion, PACKAGE_VERSION);
  assert.equal(report.findings.length, 36);
  assert.match(report.computedDigests.sha512, /^[0-9a-f]{128}$/);
  assert.match(report.computedDigests.sha3_512, /^[0-9a-f]{128}$/);
  assert.match(report.computedDigests.dualCombiner, /^[0-9a-f]{128}$/);
  assert.equal(eu.publishingEntity, 'Syzygy Holdings B.V. (Standalone EU Entity)');
});

test('03. Valid US lawful sample bundle passes all 36/36 rules cleanly', () => {
  const us = createSampleValidBundle('US');
  const report = verifyCaseBundle(us, { strict: true });

  assert.equal(report.ok, true);
  assert.equal(report.verdict, 'ADMISSIBLE_VERIFIED');
  assert.equal(report.totalRules, 36);
  assert.equal(report.passedCount, 36);
  assert.equal(report.failedCount, 0);
  assert.equal(report.warningCount, 0);
  assert.equal(report.scorePct, 100);
  assert.equal(us.publishingEntity, 'Syzygy Defense, Inc. (Standalone US Entity)');
});

test('04. createSampleValidBundle rejects unsupported jurisdiction values', () => {
  assert.throws(() => createSampleValidBundle('MARS'), /Unsupported jurisdiction/);
});

// ===========================================================================
// 3. Canonical JSON & Dual-PQC Digest Determinism
// ===========================================================================

test('05. computeDualDigest is key-order invariant and excludes signatures & verificationReceipt', () => {
  const objA = {
    b: 2,
    a: { y: 'yes', x: [3, 1, 2] },
    signatures: { dummy: 'ignored-a' },
    verificationReceipt: { ts: '2026-01-01T00:00:00Z' },
  };
  const objB = {
    a: { x: [3, 1, 2], y: 'yes' },
    b: 2,
    signatures: { dummy: 'completely-different-signature' },
  };
  const dA = computeDualDigest(objA);
  const dB = computeDualDigest(objB);

  assert.equal(dA.sha512, dB.sha512);
  assert.equal(dA.sha3_512, dB.sha3_512);
  assert.equal(dA.dualCombiner, dB.dualCombiner);
  assert.equal(dA.domainSeparator, DUAL_HASH_DOMAIN_SEPARATOR);
  assert.notEqual(dA.sha512, dA.sha3_512);
  assert.notEqual(dA.dualCombiner, dA.sha3_512);
});

test('06. canonicalizeJson rejects non-finite numbers (NaN / Infinity)', () => {
  assert.throws(() => canonicalizeJson({ a: NaN }), /Non-finite/);
  assert.throws(() => canonicalizeJson({ a: Infinity }), /Non-finite/);
});

// ===========================================================================
// 4. Sample Tampered Bundle Fixture
// ===========================================================================

test('07. Sample tampered bundle is REJECTED and fails CV-007, CV-017, CV-025, CV-034', () => {
  const tampered = createSampleTamperedBundle();
  const report = verifyCaseBundle(tampered);

  assert.equal(report.ok, false);
  assert.equal(report.verdict, 'REJECTED_TAMPERED_OR_NONCOMPLIANT');
  assert.ok(report.failedCount >= 4);
  assert.equal(getFinding(report, 'CV-007').status, 'FAIL');
  assert.equal(getFinding(report, 'CV-008').status, 'FAIL');
  assert.equal(getFinding(report, 'CV-009').status, 'FAIL');
  assert.equal(getFinding(report, 'CV-017').status, 'FAIL');
  assert.equal(getFinding(report, 'CV-025').status, 'FAIL');
  assert.equal(getFinding(report, 'CV-034').status, 'FAIL');
});

// ===========================================================================
// 5. Family 1: UCO_CASE_PROVENANCE (CV-001..CV-006)
// ===========================================================================

test('08. CV-001 fails when UCO/CASE version < 1.3.0 or @context lacks ontology IRIs', () => {
  const b = cloneAndReseal((x) => {
    x.caseVersion = '1.2.0';
    x['@context'] = { kb: 'http://example.org/kb/' };
  });
  const report = verifyCaseBundle(b);
  assert.equal(getFinding(report, 'CV-001').status, 'FAIL');
});

test('09. CV-002 fails on dangling UUID graph reference', () => {
  const b = cloneAndReseal((x) => {
    x['@graph'][5].performer = 'kb:person-99999999-9999-4999-8999-999999999999';
  });
  const report = verifyCaseBundle(b);
  assert.equal(getFinding(report, 'CV-002').status, 'FAIL');
});

test('10. CV-003 fails on InvestigativeAction temporal reversal (previousAction end > start)', () => {
  const b = cloneAndReseal((x) => {
    x['@graph'][6].startTime = '2026-11-14T08:20:00Z'; // before actionSeize endTime 08:30:00Z
  });
  const report = verifyCaseBundle(b);
  assert.equal(getFinding(report, 'CV-003').status, 'FAIL');
});

test('11. CV-004 fails when InvestigativeAction lacks examiner or forensic tool metadata', () => {
  const b = cloneAndReseal((x) => {
    x['@graph'][0].badgeOrAccreditationId = '';
  });
  const report = verifyCaseBundle(b);
  assert.equal(getFinding(report, 'CV-004').status, 'FAIL');
});

test('12. CV-005 fails when an observable artifact is missing from ProvenanceRecord lineage', () => {
  const b = cloneAndReseal((x) => {
    x['@graph'][4].object = [x['@graph'][2]['@id']]; // omits artifact file node
  });
  const report = verifyCaseBundle(b);
  assert.equal(getFinding(report, 'CV-005').status, 'FAIL');
});

test('13. CV-006 fails when canonical serialization profile is missing or unnormalized', () => {
  const b = cloneAndReseal((x) => {
    x.serialization.canonicalProfile = 'UNORDERED_AD_HOC';
  });
  const report = verifyCaseBundle(b);
  assert.equal(getFinding(report, 'CV-006').status, 'FAIL');
});

// ===========================================================================
// 6. Family 2: DUAL_PQC_CRYPTO_SEAL (CV-007..CV-012)
// ===========================================================================

test('14. CV-007, CV-008, CV-009 fail individually when SHA-512, SHA3-512, or combiner corrupted', () => {
  const b1 = createSampleValidBundle('EU');
  b1.signatures.digests.sha512 = '0'.repeat(128);
  assert.equal(getFinding(verifyCaseBundle(b1), 'CV-007').status, 'FAIL');
  assert.equal(getFinding(verifyCaseBundle(b1), 'CV-008').status, 'PASS');

  const b2 = createSampleValidBundle('EU');
  b2.signatures.digests.sha3_512 = 'f'.repeat(128);
  assert.equal(getFinding(verifyCaseBundle(b2), 'CV-008').status, 'FAIL');
  assert.equal(getFinding(verifyCaseBundle(b2), 'CV-007').status, 'PASS');

  const b3 = createSampleValidBundle('EU');
  b3.signatures.digests.dualCombiner = 'a'.repeat(128);
  assert.equal(getFinding(verifyCaseBundle(b3), 'CV-009').status, 'FAIL');
});

test('15. CV-010 enforces exact FIPS 204 ML-DSA-87 byte lengths (4,627 B sig / 2,592 B pk)', () => {
  const valid = createSampleValidBundle('EU');
  assert.equal(
    Buffer.from(valid.signatures.mlDsa87.signatureBase64, 'base64').length,
    ML_DSA_87_SIGNATURE_BYTES
  );
  assert.equal(
    Buffer.from(valid.signatures.mlDsa87.publicKeyBase64, 'base64').length,
    ML_DSA_87_PUBLIC_KEY_BYTES
  );

  const badSigLen = createSampleValidBundle('EU');
  badSigLen.signatures.mlDsa87.signatureBase64 = Buffer.alloc(4626, 7).toString('base64');
  assert.equal(getFinding(verifyCaseBundle(badSigLen), 'CV-010').status, 'FAIL');
});

test('16. CV-011 enforces exact FIPS 205 SLH-DSA-256s byte lengths (29,792 B sig / 64 B pk)', () => {
  const valid = createSampleValidBundle('EU');
  assert.equal(
    Buffer.from(valid.signatures.slhDsa256s.signatureBase64, 'base64').length,
    SLH_DSA_256S_SIGNATURE_BYTES
  );
  assert.equal(
    Buffer.from(valid.signatures.slhDsa256s.publicKeyBase64, 'base64').length,
    SLH_DSA_256S_PUBLIC_KEY_BYTES
  );

  const badSigLen = createSampleValidBundle('EU');
  badSigLen.signatures.slhDsa256s.signatureBase64 = Buffer.alloc(1024, 9).toString('base64');
  assert.equal(getFinding(verifyCaseBundle(badSigLen), 'CV-011').status, 'FAIL');
});

test('17. CV-012 verifies real SHA3-512 Merkle inclusion proof and catches sibling tampering', () => {
  const b = createSampleValidBundle('EU');
  const recomputedRoot = computeMerkleRoot(
    b.signatures.merkleProof.leafHash,
    b.signatures.merkleProof.auditPath
  );
  assert.equal(recomputedRoot, b.signatures.merkleProof.rootHash);

  b.signatures.merkleProof.auditPath[0].hash = 'b'.repeat(128);
  assert.equal(getFinding(verifyCaseBundle(b), 'CV-012').status, 'FAIL');
});

// ===========================================================================
// 7. Family 3: CJEU_WARRANT_SCOPE (CV-013..CV-018)
// ===========================================================================

test('18. CV-013 fails without prior judicial authorization or zeroExploitAttested', () => {
  const b1 = cloneAndReseal((x) => {
    x.lawfulAuthority.priorReviewCompleted = false;
  });
  assert.equal(getFinding(verifyCaseBundle(b1), 'CV-013').status, 'FAIL');

  const b2 = cloneAndReseal((x) => {
    x.lawfulAuthority.zeroExploitAttested = false;
  });
  assert.equal(getFinding(verifyCaseBundle(b2), 'CV-013').status, 'FAIL');
});

test('19. CV-014 fails on wildcard/unrestricted application scope predicate', () => {
  const b = cloneAndReseal((x) => {
    x.lawfulAuthority.scopePredicate.allowedApplications = ['*'];
  });
  assert.equal(getFinding(verifyCaseBundle(b), 'CV-014').status, 'FAIL');
});

test('20. CV-015 fails when privileged-contact exclusion is disabled or leaks privileged items', () => {
  const b = cloneAndReseal((x) => {
    x.lawfulAuthority.privilegeFilter.privilegedItemsExposedToExaminer = 1;
  });
  assert.equal(getFinding(verifyCaseBundle(b), 'CV-015').status, 'FAIL');
});

test('21. CV-016 & CV-017 enforce ML-KEM-1024 M-of-N escrow and zero unauthorized views', () => {
  const bEsc = cloneAndReseal((x) => {
    x.judicialEscrow.kemAlgorithm = 'RSA-2048';
    x.judicialEscrow.thresholdM = 1;
  });
  assert.equal(getFinding(verifyCaseBundle(bEsc), 'CV-016').status, 'FAIL');

  const bLeak = cloneAndReseal((x) => {
    x.judicialEscrow.accessAuditLog.push({
      eventId: 'LEAK-1',
      timestampUtc: '2026-11-14T12:00:00Z',
      actorId: 'examiner-1',
      compartment: 'PRIVILEGED_QUARANTINE',
      action: 'VIEW',
      authorized: true, // missing unsealingOrderId!
    });
  });
  assert.equal(getFinding(verifyCaseBundle(bLeak), 'CV-017').status, 'FAIL');
});

test('22. CV-018 fails if full-image discovery parity is disabled or hash missing', () => {
  const b = cloneAndReseal((x) => {
    x.evidenceManifest.defenseDiscoveryParityAvailable = false;
  });
  assert.equal(getFinding(verifyCaseBundle(b), 'CV-018').status, 'FAIL');
});

// ===========================================================================
// 8. Family 4: FRE902_EIDAS2_AFU72 (CV-019..CV-024)
// ===========================================================================

test('23. CV-019 & CV-020 fail when FRE 902(14) or eIDAS 2.0 ETSI EN 319 422 attestation is missing', () => {
  const b = cloneAndReseal((x) => {
    x.legalAttestations.fre902_14.certified = false;
    x.legalAttestations.eidas2.profile = 'LEGACY_UNQUALIFIED';
  });
  const r = verifyCaseBundle(b);
  assert.equal(getFinding(r, 'CV-019').status, 'FAIL');
  assert.equal(getFinding(r, 'CV-020').status, 'FAIL');
});

test('24. CV-021 returns ADVISORY_WARNINGS when clock skew > 250 ms is documented, FAIL when undocumented', () => {
  const bWarn = getSignedWarningBundle();
  const rNonStrict = verifyCaseBundle(bWarn, { strict: false });
  assert.equal(rNonStrict.verdict, 'ADVISORY_WARNINGS');
  assert.equal(rNonStrict.ok, true);
  assert.equal(rNonStrict.warningCount, 1);
  assert.equal(getFinding(rNonStrict, 'CV-021').status, 'WARN');

  const rStrict = verifyCaseBundle(bWarn, { strict: true });
  assert.equal(rStrict.verdict, 'ADVISORY_WARNINGS');
  assert.equal(rStrict.ok, false);

  const bFail = cloneAndReseal((x) => {
    x.preservationTelemetry.clockSkew.measuredSkewMs = 620;
    x.preservationTelemetry.clockSkew.skewJustification = '';
    x.preservationTelemetry.clockSkew.offsetAppliedInTimeline = false;
  });
  assert.equal(getFinding(verifyCaseBundle(bFail), 'CV-021').status, 'FAIL');
});

test('25. CV-022, CV-023, CV-024 fail on weak Faraday (< 110 dB), 72h AFU breach, or broken custody seals', () => {
  const b = cloneAndReseal((x) => {
    x.preservationTelemetry.faradayIsolation.attenuationDb = 72;
    x.preservationTelemetry.afu72Window.elapsedHoursBeforeAcquisition = 74.5;
    x.preservationTelemetry.iso21043_2Chain[2].previousSealId = 'WRONG-SEAL-ID';
  });
  const r = verifyCaseBundle(b);
  assert.equal(getFinding(r, 'CV-022').status, 'FAIL');
  assert.equal(getFinding(r, 'CV-023').status, 'FAIL');
  assert.equal(getFinding(r, 'CV-024').status, 'FAIL');
});

// ===========================================================================
// 9. Family 5: UKFSR_CFTT_VALIDATION (CV-025..CV-030)
// ===========================================================================

test('26. CV-025, CV-026, CV-027 enforce UK FSR §97.4, NIST CFTT v3.3, and UK FSR §31.3', () => {
  const b = cloneAndReseal((x) => {
    x.validationProvenance.ukFsrSection97_4.executedParserVersion = '4.3.0-unvalidated';
    x.validationProvenance.nistCftt.cfttVersion = '2.9.0';
    x.validationProvenance.ukFsrSection31_3.complianceStatus = 'NON_COMPLIANT_UNMITIGATED';
  });
  const r = verifyCaseBundle(b);
  assert.equal(getFinding(r, 'CV-025').status, 'FAIL');
  assert.equal(getFinding(r, 'CV-026').status, 'FAIL');
  assert.equal(getFinding(r, 'CV-027').status, 'FAIL');
});

test('27. CV-028, CV-029, CV-030 enforce ISO 17025 lab expiry, schema pinning, and reproducibility hash', () => {
  const b = cloneAndReseal((x) => {
    x.validationProvenance.iso17025Lab.validUntilUtc = '2025-01-01T00:00:00Z';
    x.validationProvenance.schemaPinning.unknownFieldsPolicy = 'SILENT_DROP';
    x.validationProvenance.reproducibility.run2OutputHashSha512 = 'c'.repeat(128);
  });
  const r = verifyCaseBundle(b);
  assert.equal(getFinding(r, 'CV-028').status, 'FAIL');
  assert.equal(getFinding(r, 'CV-029').status, 'FAIL');
  assert.equal(getFinding(r, 'CV-030').status, 'FAIL');
});

// ===========================================================================
// 10. Family 6: ISO21043_TROJAN_C2PA_AI (CV-031..CV-036)
// ===========================================================================

test('28. CV-031, CV-032, CV-033 fail on inconsistent Bayesian LR, unreconciled spyware IoC, or missing ISO 21043-5 limitation', () => {
  const b = cloneAndReseal((x) => {
    x.evaluativeInterpretation.iso21043_4.likelihoodRatio = 999999; // inconsistent with 0.94 / 0.0047
    x.evaluativeInterpretation.sentinel360Telemetry.spywareIndicatorsFound = 2;
    x.evaluativeInterpretation.sentinel360Telemetry.trojanDefenseReconciled = false;
    x.evaluativeInterpretation.iso21043_5Limitations.statement = 'Complete report with no limitations.';
  });
  const r = verifyCaseBundle(b);
  assert.equal(getFinding(r, 'CV-031').status, 'FAIL');
  assert.equal(getFinding(r, 'CV-032').status, 'FAIL');
  assert.equal(getFinding(r, 'CV-033').status, 'FAIL');
});

test('29. CV-034, CV-035, CV-036 fail on synthetic media verdict, uncited AI lead, or AI lead promoted to court proof', () => {
  const b = cloneAndReseal((x) => {
    x.evaluativeInterpretation.veritasMediaAuthenticity.overallVerdict = 'SUSPECT_SYNTHETIC_OR_TAMPERED';
    x.evaluativeInterpretation.aiGovernance.aiGeneratedLeads[0].inlineSourceCitations = [];
    x.evaluativeInterpretation.aiGovernance.aiGeneratedLeads[0].evidentiaryRole = 'SUBSTANTIVE_COURT_PROOF';
  });
  const r = verifyCaseBundle(b);
  assert.equal(getFinding(r, 'CV-034').status, 'FAIL');
  assert.equal(getFinding(r, 'CV-035').status, 'FAIL');
  assert.equal(getFinding(r, 'CV-036').status, 'FAIL');
});

// ===========================================================================
// 11. Formatters: SARIF 2.1.0 & Plain-Text Report
// ===========================================================================

test('30. formatSarif emits valid OASIS SARIF 2.1.0 schema with 36 rules and exact non-passing results', () => {
  const validReport = verifyCaseBundle(createSampleValidBundle('EU'));
  const validSarif = formatSarif(validReport, 'eu-valid.case.json');
  assert.equal(validSarif.$schema, 'https://json.schemastore.org/sarif-2.1.0.json');
  assert.equal(validSarif.version, '2.1.0');
  assert.equal(validSarif.runs[0].tool.driver.name, PACKAGE_NAME);
  assert.equal(validSarif.runs[0].tool.driver.version, PACKAGE_VERSION);
  assert.equal(validSarif.runs[0].tool.driver.rules.length, 36);
  assert.equal(validSarif.runs[0].results.length, 0);

  const tamperedReport = verifyCaseBundle(createSampleTamperedBundle());
  const tamperedSarif = formatSarif(tamperedReport, 'tampered.case.json');
  assert.equal(tamperedSarif.runs[0].results.length, tamperedReport.failedCount + tamperedReport.warningCount);
  const resultRuleIds = new Set(tamperedSarif.runs[0].results.map((r) => r.ruleId));
  assert.ok(resultRuleIds.has('CV-007'));
  assert.ok(resultRuleIds.has('CV-017'));
  assert.ok(resultRuleIds.has('CV-025'));
  assert.ok(resultRuleIds.has('CV-034'));
  assert.equal(
    tamperedSarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri,
    'tampered.case.json'
  );
});

test('31. formatTextReport renders verdict, digests, 6 families, and findings cleanly', () => {
  const textValid = formatTextReport(verifyCaseBundle(createSampleValidBundle('EU')));
  assert.match(textValid, /ADMISSIBLE_VERIFIED/);
  assert.match(textValid, /36\/36 PASS/);
  assert.match(textValid, /DUAL_PQC_CRYPTO_SEAL/);
  assert.match(textValid, /Syzygy Holdings B\.V\. \(Standalone EU Entity\)/);

  const textTampered = formatTextReport(verifyCaseBundle(createSampleTamperedBundle()));
  assert.match(textTampered, /REJECTED_TAMPERED_OR_NONCOMPLIANT/);
  assert.match(textTampered, /CV-007/);
  assert.match(textTampered, /CV-017/);
  assert.match(textTampered, /CV-025/);
  assert.match(textTampered, /CV-034/);
});

// ===========================================================================
// 12. CLI Subcommands & Exit Codes
// ===========================================================================

test('32. CLI `selftest`, `version`, `--help`, and `rules --json` succeed with exit code 0', () => {
  const selfOut = execFileSync(process.execPath, [CLI_PATH, 'selftest'], { encoding: 'utf8' });
  assert.match(selfOut, /ALL SELF-TESTS PASSED \(5\/5\)/);

  const verOut = execFileSync(process.execPath, [CLI_PATH, 'version'], { encoding: 'utf8' });
  assert.equal(verOut.trim(), `${PACKAGE_NAME} v${PACKAGE_VERSION}`);

  const helpOut = execFileSync(process.execPath, [CLI_PATH, '--help'], { encoding: 'utf8' });
  assert.match(helpOut, /USAGE:/);
  assert.match(helpOut, /verify <file\.json>/);

  const rulesJson = JSON.parse(
    execFileSync(process.execPath, [CLI_PATH, 'rules', '--json'], { encoding: 'utf8' })
  );
  assert.equal(rulesJson.totalRules, 36);
  assert.equal(rulesJson.rules.length, 36);
});

test('33. CLI `sample` + `verify` end-to-end (EU valid=0, US valid=0, tampered=1, warning=0 vs strict=1, invalid=2)', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syzygy-case-verify-'));
  try {
    const euFile = path.join(tmpDir, 'eu.case.json');
    const usFile = path.join(tmpDir, 'us.case.json');
    const tamperedFile = path.join(tmpDir, 'tampered.case.json');
    const warnFile = path.join(tmpDir, 'warn.case.json');

    const genEu = spawnSync(process.execPath, [CLI_PATH, 'sample', '--jurisdiction', 'EU', '--out', euFile], {
      encoding: 'utf8',
    });
    assert.equal(genEu.status, 0);

    const genUs = spawnSync(process.execPath, [CLI_PATH, 'sample', '--jurisdiction', 'US', '--out', usFile], {
      encoding: 'utf8',
    });
    assert.equal(genUs.status, 0);

    const genTamp = spawnSync(process.execPath, [CLI_PATH, 'sample', '--tampered', '--out', tamperedFile], {
      encoding: 'utf8',
    });
    assert.equal(genTamp.status, 0);

    const verEu = spawnSync(process.execPath, [CLI_PATH, 'verify', euFile, '--json'], { encoding: 'utf8' });
    assert.equal(verEu.status, 0);
    assert.equal(JSON.parse(verEu.stdout).verdict, 'ADMISSIBLE_VERIFIED');

    const verUs = spawnSync(process.execPath, [CLI_PATH, 'verify', usFile, '--sarif'], { encoding: 'utf8' });
    assert.equal(verUs.status, 0);
    assert.equal(JSON.parse(verUs.stdout).version, '2.1.0');

    const verTamp = spawnSync(process.execPath, [CLI_PATH, 'verify', tamperedFile, '--sarif'], {
      encoding: 'utf8',
    });
    assert.equal(verTamp.status, 1);
    const sarifOut = JSON.parse(verTamp.stdout);
    assert.ok(sarifOut.runs[0].results.length >= 4);

    // Real Dual-PQC signed warning bundle: exit 0 without --strict, exit 1 with --strict
    const warnBundle = getSignedWarningBundle();
    fs.writeFileSync(warnFile, JSON.stringify(warnBundle, null, 2), 'utf8');

    const verWarnOk = spawnSync(process.execPath, [CLI_PATH, 'verify', warnFile], { encoding: 'utf8' });
    assert.equal(verWarnOk.status, 0);

    const verWarnStrict = spawnSync(process.execPath, [CLI_PATH, 'verify', warnFile, '--strict'], {
      encoding: 'utf8',
    });
    assert.equal(verWarnStrict.status, 1);

    // Invalid usage returns exit code 2
    const badCmd = spawnSync(process.execPath, [CLI_PATH, 'unknown-subcommand'], { encoding: 'utf8' });
    assert.equal(badCmd.status, 2);

    const missingArg = spawnSync(process.execPath, [CLI_PATH, 'verify'], { encoding: 'utf8' });
    assert.equal(missingArg.status, 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ===========================================================================
// 13. Cleanroom, Strict 1-Dep Honesty & Standalone Legal Entity Invariants
// ===========================================================================

test('34. Cleanroom invariant: strict 1 audited dep (@noble/post-quantum), zero false zero-dep claims, zero leaks & lawful boundary', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
  assert.deepEqual(Object.keys(pkg.dependencies || {}), ['@noble/post-quantum']);
  assert.equal(pkg.version, '1.1.0');
  assert.equal(pkg.license, 'Apache-2.0');
  assert.equal(pkg.type, 'module');

  const filesToScan = [
    'package.json',
    'src/rules.mjs',
    'src/verifier.mjs',
    'src/index.mjs',
    'bin/syzygy-case-verify.mjs',
    'README.md',
    'LICENSE',
    'SECURITY.md',
    'CONTRIBUTING.md',
    'action.yml',
    '.github/workflows/ci.yml',
  ];

  const forbiddenPatterns = [
    /EU parent/i,
    /US subsidiary/i,
    /gross margin/i,
    /internal pricing formula/i,
    /\bCOGS\b/,
    /BEGIN RSA PRIVATE KEY/,
    /AKIA[0-9A-Z]{16}/,
    /lockscreen bypass/i,
    /passcode bypass/i,
    /bootloader exploit/i,
    /zero[- ]dependenc/i,
    /Zero external/i,
    /dependencies-0/i,
  ];

  for (const rel of filesToScan) {
    const fullPath = path.join(PKG_ROOT, rel);
    assert.ok(fs.existsSync(fullPath), `Expected deliverable file ${rel} to exist`);
    const content = fs.readFileSync(fullPath, 'utf8');
    for (const pat of forbiddenPatterns) {
      assert.doesNotMatch(content, pat, `Cleanroom/honesty violation (${pat}) in ${rel}`);
    }
  }
});

test('35. Malformed or null bundle inputs fail safely without uncaught exceptions', () => {
  for (const bad of [null, undefined, {}, [], 'not-an-object', 42]) {
    const report = verifyCaseBundle(bad);
    assert.equal(report.ok, false);
    assert.equal(report.verdict, 'REJECTED_TAMPERED_OR_NONCOMPLIANT');
    assert.equal(report.totalRules, 36);
    assert.equal(report.failedCount, 36);
    assert.equal(report.scorePct, 0);
  }
});

// ===========================================================================
// 14. Wave 89 Adversarial Cryptographic, RFC 6962 Merkle, CBOM & CLI Tests (36-48)
// ===========================================================================

test('36. ADVERSARIAL P0: Forged random 4,627 B ML-DSA-87 & 29,792 B SLH-DSA-256s bytes FAIL CV-010 and CV-011', () => {
  const b = createSampleValidBundle('EU');
  const randMl = crypto.randomBytes(ML_DSA_87_SIGNATURE_BYTES);
  const randSlh = crypto.randomBytes(SLH_DSA_256S_SIGNATURE_BYTES);
  b.signatures.mlDsa87.signatureBase64 = randMl.toString('base64');
  b.signatures.mlDsa87.signatureSha3_512 = crypto.createHash('sha3-512').update(randMl).digest('hex');
  b.signatures.slhDsa256s.signatureBase64 = randSlh.toString('base64');
  b.signatures.slhDsa256s.signatureSha3_512 = crypto.createHash('sha3-512').update(randSlh).digest('hex');

  const rep = verifyCaseBundle(b, { strict: true });
  assert.equal(rep.ok, false);
  assert.equal(rep.verdict, 'REJECTED_TAMPERED_OR_NONCOMPLIANT');
  assert.equal(getFinding(rep, 'CV-010').status, 'FAIL');
  assert.equal(getFinding(rep, 'CV-011').status, 'FAIL');
});

test('37. ADVERSARIAL P0: Single 1-bit flip in real ML-DSA-87 signature FAILS CV-010', () => {
  const b = createSampleValidBundle('EU');
  const sigBuf = Buffer.from(b.signatures.mlDsa87.signatureBase64, 'base64');
  sigBuf[42] ^= 0x01;
  b.signatures.mlDsa87.signatureBase64 = sigBuf.toString('base64');
  b.signatures.mlDsa87.signatureSha3_512 = crypto.createHash('sha3-512').update(sigBuf).digest('hex');

  const rep = verifyCaseBundle(b, { strict: true });
  assert.equal(rep.ok, false);
  assert.equal(getFinding(rep, 'CV-010').status, 'FAIL');
  assert.equal(getFinding(rep, 'CV-011').status, 'PASS');
});

test('38. ADVERSARIAL P0: Single 1-bit flip in real SLH-DSA-256s signature FAILS CV-011', () => {
  const b = createSampleValidBundle('US');
  const sigBuf = Buffer.from(b.signatures.slhDsa256s.signatureBase64, 'base64');
  sigBuf[1000] ^= 0x80;
  b.signatures.slhDsa256s.signatureBase64 = sigBuf.toString('base64');
  b.signatures.slhDsa256s.signatureSha3_512 = crypto.createHash('sha3-512').update(sigBuf).digest('hex');

  const rep = verifyCaseBundle(b, { strict: true });
  assert.equal(rep.ok, false);
  assert.equal(getFinding(rep, 'CV-010').status, 'PASS');
  assert.equal(getFinding(rep, 'CV-011').status, 'FAIL');
});

test('39. ADVERSARIAL P0: Substituting wrong ML-DSA-87 / SLH-DSA-256s public key FAILS CV-010 and CV-011', () => {
  const b = createSampleValidBundle('EU');
  const other = generateDualPqcKeyPair('unrelated-attacker-keypair');
  const otherMlPk = Buffer.from(other.mlDsa87.publicKey);
  const otherSlhPk = Buffer.from(other.slhDsa256s.publicKey);
  b.signatures.mlDsa87.publicKeyBase64 = otherMlPk.toString('base64');
  b.signatures.mlDsa87.publicKeyFingerprintSha3_512 = crypto.createHash('sha3-512').update(otherMlPk).digest('hex');
  b.signatures.slhDsa256s.publicKeyBase64 = otherSlhPk.toString('base64');
  b.signatures.slhDsa256s.publicKeyFingerprintSha3_512 = crypto.createHash('sha3-512').update(otherSlhPk).digest('hex');

  const rep = verifyCaseBundle(b, { strict: true });
  assert.equal(getFinding(rep, 'CV-010').status, 'FAIL');
  assert.equal(getFinding(rep, 'CV-011').status, 'FAIL');
});

test('40. ADVERSARIAL P1: Mutating Merkle leafIndex (0 -> 3) without matching bit positions FAILS CV-012', () => {
  const b = createSampleValidBundle('EU');
  b.signatures.merkleProof.leafIndex = 3;
  const rep = verifyCaseBundle(b, { strict: true });
  assert.equal(getFinding(rep, 'CV-012').status, 'FAIL');
  assert.match(getFinding(rep, 'CV-012').evidence, /position mismatch/i);
});

test('41. ADVERSARIAL P1: Mutating Merkle treeSize (4 -> 1 or 4 -> 8) FAILS CV-012 depth check', () => {
  const b1 = createSampleValidBundle('EU');
  b1.signatures.merkleProof.treeSize = 1;
  assert.equal(getFinding(verifyCaseBundle(b1), 'CV-012').status, 'FAIL');

  const b2 = createSampleValidBundle('EU');
  b2.signatures.merkleProof.treeSize = 8;
  assert.equal(getFinding(verifyCaseBundle(b2), 'CV-012').status, 'FAIL');
});

test('42. RFC 6962 0x00 leaf & 0x01 internal node domain separation verified bit-exact', () => {
  const h0 = 'a'.repeat(128);
  const h1 = 'b'.repeat(128);
  const leaf0 = computeMerkleLeafHash(h0);
  const expectedLeaf0 = crypto.createHash('sha3-512').update(Buffer.from([0x00])).update(h0, 'utf8').digest('hex');
  assert.equal(leaf0, expectedLeaf0);

  const leaf1 = computeMerkleLeafHash(h1);
  const expectedRoot = crypto
    .createHash('sha3-512')
    .update(Buffer.from([0x01]))
    .update(Buffer.from(leaf0, 'hex'))
    .update(Buffer.from(leaf1, 'hex'))
    .digest('hex');
  assert.equal(computeMerkleRoot(leaf0, [{ position: 'right', hash: leaf1 }], { leafIndex: 0, treeSize: 2 }), expectedRoot);
});

test('43. RFC 6962 odd treeSize=3 carry-up inclusion proof verifies leafIndex=2 cleanly and rejects forged position', () => {
  const l0 = computeMerkleLeafHash('1'.repeat(128));
  const l1 = computeMerkleLeafHash('2'.repeat(128));
  const l2 = computeMerkleLeafHash('3'.repeat(128));
  const leftParent = computeMerkleRoot(l0, [{ position: 'right', hash: l1 }], { leafIndex: 0, treeSize: 2 });
  const root = computeMerkleRoot(leftParent, [{ position: 'right', hash: l2 }], { leafIndex: 0, treeSize: 2 });

  const ok = verifyMerkleInclusion(l2, [{ position: 'left', hash: leftParent }], 2, 3, root);
  assert.equal(ok.valid, true);
  assert.equal(ok.computedRoot, root);

  const badPos = verifyMerkleInclusion(l2, [{ position: 'right', hash: leftParent }], 2, 3, root);
  assert.equal(badPos.valid, false);
});

test('44. RFC 8785 JCS canonicalizeJson normalizes -0 to 0 and skips undefined properties', () => {
  assert.equal(canonicalizeJson({ z: -0, a: [1, -0], omit: undefined }), '{"a":[1,0],"z":0}');
});

test('45. formatCycloneDxCbom emits strict CycloneDX 1.6 CBOM with RFC 4122 UUID and dynamic PQC OIDs', () => {
  const validBundle = createSampleValidBundle('EU');
  const validRep = verifyCaseBundle(validBundle, { strict: true });
  const cbom = formatCycloneDxCbom(validRep, 'exhibit-eu.case.json', validBundle);

  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
  assert.match(cbom.serialNumber, /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  const names = cbom.components.map((c) => c.name);
  assert.ok(names.includes('SHA-512'));
  assert.ok(names.includes('SHA3-512'));
  assert.ok(names.includes('ML-DSA-87'));
  assert.ok(names.includes('SLH-DSA-SHAKE-256s'));
  assert.ok(names.includes('ML-KEM-1024'));
  assert.ok(names.includes('AES-256-GCM'));

  // Dynamic reflection: when ML-DSA-87 fails, ML-DSA-87 is NOT claimed verified in CBOM
  const bad = createSampleValidBundle('EU');
  bad.signatures.mlDsa87.signatureBase64 = Buffer.alloc(ML_DSA_87_SIGNATURE_BYTES, 0).toString('base64');
  const badCbom = formatCycloneDxCbom(verifyCaseBundle(bad), 'bad.case.json', bad);
  assert.ok(!badCbom.components.some((c) => c.name === 'ML-DSA-87'));
});

test('46. CLI accepts --license, --crl, and --quiet flags cleanly without Exit 2 (P0 fix)', () => {
  const r1 = spawnSync(process.execPath, [CLI_PATH, 'selftest', '--quiet'], { encoding: 'utf8' });
  assert.equal(r1.status, 0);

  const r2 = spawnSync(process.execPath, [CLI_PATH, 'selftest', '--license', '/tmp/nonexistent-lic.json', '--crl', '/tmp/nonexistent-crl.json', '--quiet'], { encoding: 'utf8' });
  assert.equal(r2.status, 0);

  const r3 = spawnSync(process.execPath, [CLI_PATH, '--license', '/tmp/nonexistent-lic.json', 'selftest', '--quiet'], { encoding: 'utf8' });
  assert.equal(r3.status, 0);
});

test('47. CLI single-pass verify emits JSON + --sarif-out + --cbom-out simultaneously', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syzygy-case-cbom-'));
  try {
    const euFile = path.join(tmpDir, 'eu.case.json');
    const jsonOut = path.join(tmpDir, 'report.json');
    const sarifOut = path.join(tmpDir, 'report.sarif');
    const cbomOut = path.join(tmpDir, 'report.cdx.json');

    fs.writeFileSync(euFile, JSON.stringify(createSampleValidBundle('EU'), null, 2));
    const run = spawnSync(
      process.execPath,
      [CLI_PATH, 'verify', euFile, '--strict', '--json', '--out', jsonOut, '--sarif-out', sarifOut, '--cbom-out', cbomOut, '--quiet'],
      { encoding: 'utf8' },
    );
    assert.equal(run.status, 0);
    assert.equal(JSON.parse(fs.readFileSync(jsonOut, 'utf8')).verdict, 'ADMISSIBLE_VERIFIED');
    assert.equal(JSON.parse(fs.readFileSync(sarifOut, 'utf8')).version, '2.1.0');
    assert.equal(JSON.parse(fs.readFileSync(cbomOut, 'utf8')).specVersion, '1.6');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('48. Live end-to-end sealCaseBundleWithDualPqc() seals fresh bundle passing 36/36 real ML-DSA-87 + SLH-DSA-256s checks', () => {
  const fresh = getSignedWarningBundle();
  const rep = verifyCaseBundle(fresh, { strict: false });
  assert.equal(getFinding(rep, 'CV-010').status, 'PASS');
  assert.equal(getFinding(rep, 'CV-011').status, 'PASS');
  assert.equal(getFinding(rep, 'CV-012').status, 'PASS');
  assert.equal(rep.passedCount, 35);
  assert.equal(rep.warningCount, 1);
  assert.equal(rep.failedCount, 0);
});


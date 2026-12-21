/**
 * @fileoverview Comprehensive zero-dependency Node.js (`node:test`) test suite
 * for @syzygy-pqc/case-verify v1.0.0.
 *
 * Covers:
 *   - 36-rule catalog invariants (CV-001..CV-036 across 6 families x 6 rules)
 *   - Valid EU & US UCO/CASE 1.3+ bundles passing 36/36 rules
 *   - Deterministic Dual-PQC digest computation (SHA-512, SHA3-512, domain-separated combiner)
 *   - Sample tampered bundle catching CV-007, CV-017, CV-025, CV-034
 *   - Granular failure/warning tests across all 36 rules (CV-001 through CV-036)
 *   - Advisory warnings & --strict escalation semantics
 *   - OASIS SARIF 2.1.0 schema & plain-text report formatting
 *   - CLI subcommands (`verify`, `selftest`, `sample`, `rules`, `version`, `--help`) and exit codes
 *   - Cleanroom zero-dependency, standalone legal entity, zero-leak, and strict lawful boundary checks
 *
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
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
  computeMerkleRoot,
  verifyCaseBundle,
  createSampleValidBundle,
  createSampleTamperedBundle,
  formatSarif,
  formatTextReport,
} from '../src/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PKG_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(PKG_ROOT, 'bin', 'syzygy-case-verify.mjs');

/**
 * Helper to deep-clone a valid EU bundle and re-seal its digests/PQC envelope
 * after modifying a specific field so only the targeted rule fails.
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
  assert.equal(report.verifierVersion, '1.0.0');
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
  const bWarn = cloneAndReseal((x) => {
    x.preservationTelemetry.clockSkew.measuredSkewMs = 480;
    x.preservationTelemetry.clockSkew.skewJustification =
      'Handset RTC drifted while in airplane mode; +480 ms offset calibrated in timeline.';
    x.preservationTelemetry.clockSkew.offsetAppliedInTimeline = true;
  });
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
  assert.match(selfOut, /ALL SELF-TESTS PASSED \(4\/4\)/);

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

    // Warning bundle: exit 0 without --strict, exit 1 with --strict
    const warnBundle = cloneAndReseal((x) => {
      x.preservationTelemetry.clockSkew.measuredSkewMs = 400;
      x.preservationTelemetry.clockSkew.skewJustification =
        'Documented airplane-mode RTC drift calibrated in timeline.';
      x.preservationTelemetry.clockSkew.offsetAppliedInTimeline = true;
    });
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
// 13. Cleanroom, Zero-Dependency & Standalone Legal Entity Invariants
// ===========================================================================

test('34. Cleanroom invariant: zero runtime dependencies, zero leaks, strict standalone entities & lawful boundary', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
  assert.deepEqual(pkg.dependencies, {});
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
  ];

  for (const rel of filesToScan) {
    const fullPath = path.join(PKG_ROOT, rel);
    assert.ok(fs.existsSync(fullPath), `Expected deliverable file ${rel} to exist`);
    const content = fs.readFileSync(fullPath, 'utf8');
    for (const pat of forbiddenPatterns) {
      assert.doesNotMatch(content, pat, `Cleanroom violation (${pat}) in ${rel}`);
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

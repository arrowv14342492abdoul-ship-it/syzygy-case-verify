#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson =
    __syzArgv.includes('--json') ||
    __syzArgv.includes('--sarif') ||
    __syzArgv.includes('--cbom') ||
    __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif') || a.startsWith('--format=cbom'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      // case-verify returns 1 on non-compliant bundles and 2 on CLI syntax errors; map 1 -> CTA non-compliant signal
      const ctaCode = code === 1 ? 2 : 0;
      if (code === 2) return;
      __syzEmitCta({
        pkgSlug: 'case-verify',
        starterSkuId: 'syz-pqc-radar-mtc-starter-mo',
        cliffSlug: 'cnsa2-cra-nis2-jan1',
        quiet: __syzQuiet,
        jsonMode: __syzJson,
        exitCode: ctaCode,
      });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @fileoverview Executable CLI for @syzygy-pqc/case-verify v1.1.0.
 * Node.js (>= 22) ESM with 1 audited runtime dependency (`@noble/post-quantum`
 * for real FIPS 204 ML-DSA-87 and FIPS 205 SLH-DSA-256s cryptographic verification).
 *
 * Strictly lawful, warrant/consent-authorized, zero-exploit, court-admissible DFIR verification only.
 *
 * Commands:
 *   verify <file.json> [--json] [--sarif] [--cbom] [--strict] [--out <file>] [--sarif-out <file>] [--cbom-out <file>] [--license <file>] [--crl <file>] [--quiet]
 *   selftest [--json] [--quiet]
 *   sample [--jurisdiction EU|US] [--tampered] [--out <file.json>]
 *   rules [--json] [--family <FAMILY>]
 *   version
 *   --help
 *
 * Exit codes:
 *   0  ADMISSIBLE_VERIFIED (or ADVISORY_WARNINGS when --strict is not enabled)
 *   1  REJECTED_TAMPERED_OR_NONCOMPLIANT, --strict warning violation, or runtime verification failure
 *   2  Invalid CLI usage or unsupported arguments
 *
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PACKAGE_AUTHOR,
  RULE_FAMILIES,
  CASE_VERIFY_RULES,
  ML_DSA_87_SIGNATURE_BYTES,
  SLH_DSA_256S_SIGNATURE_BYTES,
  listRulesByFamily,
  verifyCaseBundle,
  createSampleValidBundle,
  createSampleTamperedBundle,
  formatSarif,
  formatCycloneDxCbom,
  formatTextReport,
} from '../src/index.mjs';

const HELP_TEXT = `${PACKAGE_NAME} v${PACKAGE_VERSION}
Open-Core Courtroom Evidence Verifier (UCO/CASE 1.3+, Real FIPS 204/205 Dual-PQC & RFC 6962 Merkle)
${PACKAGE_AUTHOR} | Apache-2.0 License | 1 audited dep (@noble/post-quantum)
Strictly lawful, warrant/consent-authorized, zero-exploit verification only.

USAGE:
  syzygy-case-verify <command> [options]

COMMANDS:
  verify <file.json> [--json] [--sarif] [--cbom] [--strict] [--out <file>] [--sarif-out <file>] [--cbom-out <file>] [--license <file>] [--crl <file>] [--quiet]
      Verify a UCO/CASE 1.3+ courtroom evidence bundle against all 36 deterministic rules.
  selftest [--json] [--quiet]
      Run built-in end-to-end self-verification (EU 36/36, US 36/36, tampered fail, forged PQC fail, SARIF 2.1.0, CycloneDX 1.6 CBOM).
  sample [--jurisdiction EU|US] [--tampered] [--out <file.json>]
      Emit a self-consistent lawful sample UCO/CASE 1.3+ bundle with real FIPS 204/205 signatures (default: EU).
  rules [--json] [--family <FAMILY>]
      List all 36 courtroom verification rules (CV-001..CV-036).
  version
      Print CLI version.
  --help, -h
      Show this help message.

FAMILIES:
  ${RULE_FAMILIES.join(', ')}

EXIT CODES:
  0   ADMISSIBLE_VERIFIED (or ADVISORY_WARNINGS without --strict)
  1   REJECTED_TAMPERED_OR_NONCOMPLIANT, or ADVISORY_WARNINGS under --strict
  2   Invalid usage, missing required arguments, or unsupported flags

EXAMPLES:
  syzygy-case-verify selftest
  syzygy-case-verify sample --jurisdiction EU --out exhibit-eu.case.json
  syzygy-case-verify verify exhibit-eu.case.json --strict
  syzygy-case-verify verify exhibit-eu.case.json --sarif --out report.sarif --strict
  syzygy-case-verify verify exhibit-eu.case.json --cbom --out exhibit.cdx.json
  syzygy-case-verify rules --family DUAL_PQC_CRYPTO_SEAL --json
`;

const BOOLEAN_FLAGS = new Set(['json', 'sarif', 'cbom', 'strict', 'tampered', 'quiet', 'help', 'version']);
const VALUE_FLAGS = new Set(['jurisdiction', 'out', 'sarif-out', 'cbom-out', 'family', 'license', 'crl', 'format']);

/**
 * Parse CLI arguments strictly so unknown flags return exit code 2.
 * Supports --license, --crl, --quiet, --cbom, --sarif-out, and --cbom-out cleanly.
 * @param {string[]} argv
 */
function parseArgs(argv) {
  const flags = {};
  const positionals = [];

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '-h' || token === '--help') {
      flags.help = true;
    } else if (token === '-V' || token === '--version') {
      flags.version = true;
    } else if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      const key = eq !== -1 ? token.slice(2, eq) : token.slice(2);
      if (BOOLEAN_FLAGS.has(key)) {
        if (eq !== -1) {
          const v = token.slice(eq + 1).toLowerCase();
          flags[key] = v === 'true' || v === '1';
        } else {
          flags[key] = true;
        }
      } else if (VALUE_FLAGS.has(key)) {
        if (eq !== -1) {
          flags[key] = token.slice(eq + 1);
        } else {
          const next = argv[i + 1];
          if (next === undefined || next.startsWith('-')) {
            return { error: `Flag --${key} requires a value.` };
          }
          flags[key] = next;
          i += 1;
        }
      } else {
        return { error: `Unknown option: --${key}` };
      }
    } else if (token.startsWith('-') && token.length > 1) {
      return { error: `Unknown short option: ${token}` };
    } else {
      positionals.push(token);
    }
  }

  return { flags, positionals, error: null };
}

function emitOutput(content, outPath) {
  const finalStr = content.endsWith('\n') ? content : `${content}\n`;
  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, finalStr, 'utf8');
    return resolved;
  }
  process.stdout.write(finalStr);
  return null;
}

function handleVerify(positionals, flags) {
  if (positionals.length === 0) {
    process.stderr.write('Error: Missing <file.json> argument for `verify`.\nRun `syzygy-case-verify --help` for usage.\n');
    return 2;
  }
  if (positionals.length > 1) {
    process.stderr.write(`Error: Unexpected extra positional arguments: ${positionals.slice(1).join(', ')}\n`);
    return 2;
  }

  const targetFile = positionals[0];
  let rawText;
  try {
    rawText = fs.readFileSync(path.resolve(targetFile), 'utf8');
  } catch (err) {
    process.stderr.write(`Error: Could not read bundle file "${targetFile}": ${err.message}\n`);
    return 1;
  }

  let parsedBundle;
  try {
    parsedBundle = JSON.parse(rawText);
  } catch (err) {
    process.stderr.write(`Error: Invalid JSON in "${targetFile}": ${err.message}\n`);
    return 1;
  }

  const strict = Boolean(flags.strict);
  const report = verifyCaseBundle(parsedBundle, { strict });

  // Single-pass sidecar exports (used by GitHub Actions so verification executes only once!)
  if (flags['sarif-out']) {
    emitOutput(JSON.stringify(formatSarif(report, targetFile), null, 2), flags['sarif-out']);
  }
  if (flags['cbom-out']) {
    emitOutput(JSON.stringify(formatCycloneDxCbom(report, targetFile, parsedBundle), null, 2), flags['cbom-out']);
  }

  let rendered;
  if (flags.sarif || flags.format === 'sarif') {
    rendered = JSON.stringify(formatSarif(report, targetFile), null, 2);
  } else if (flags.cbom || flags.format === 'cbom') {
    rendered = JSON.stringify(formatCycloneDxCbom(report, targetFile, parsedBundle), null, 2);
  } else if (flags.json || flags.format === 'json') {
    rendered = JSON.stringify(report, null, 2);
  } else {
    rendered = formatTextReport(report);
  }

  const written = emitOutput(rendered, flags.out);
  if (written && !flags.quiet) {
    process.stderr.write(
      `Verification ${report.verdict} (${report.passedCount}/${report.totalRules} PASS, ${report.warningCount} WARN, ${report.failedCount} FAIL). Report written to ${written}\n`
    );
  }

  if (report.verdict === 'REJECTED_TAMPERED_OR_NONCOMPLIANT') return 1;
  if (report.verdict === 'ADVISORY_WARNINGS' && strict) return 1;
  return 0;
}

function handleSelftest(flags) {
  const euBundle = createSampleValidBundle('EU');
  const usBundle = createSampleValidBundle('US');
  const tamperedBundle = createSampleTamperedBundle();

  // Adversarial forged random signature check (must fail CV-010 & CV-011!)
  const forgedBundle = createSampleValidBundle('EU');
  const randMl = crypto.randomBytes(ML_DSA_87_SIGNATURE_BYTES);
  const randSlh = crypto.randomBytes(SLH_DSA_256S_SIGNATURE_BYTES);
  forgedBundle.signatures.mlDsa87.signatureBase64 = randMl.toString('base64');
  forgedBundle.signatures.mlDsa87.signatureSha3_512 = crypto.createHash('sha3-512').update(randMl).digest('hex');
  forgedBundle.signatures.slhDsa256s.signatureBase64 = randSlh.toString('base64');
  forgedBundle.signatures.slhDsa256s.signatureSha3_512 = crypto.createHash('sha3-512').update(randSlh).digest('hex');

  const euReport = verifyCaseBundle(euBundle, { strict: true });
  const usReport = verifyCaseBundle(usBundle, { strict: true });
  const tamperedReport = verifyCaseBundle(tamperedBundle, { strict: false });
  const forgedReport = verifyCaseBundle(forgedBundle, { strict: true });
  const sarif = formatSarif(tamperedReport, 'sample-tampered.case.json');
  const cbom = formatCycloneDxCbom(euReport, 'sample-eu.case.json', euBundle);

  const tamperedFailedIds = new Set(
    tamperedReport.findings.filter((f) => f.status === 'FAIL').map((f) => f.ruleId)
  );
  const forgedFailedIds = new Set(
    forgedReport.findings.filter((f) => f.status === 'FAIL').map((f) => f.ruleId)
  );
  const requiredTamperCatches = ['CV-007', 'CV-017', 'CV-025', 'CV-034'];
  const allTamperCaught = requiredTamperCatches.every((id) => tamperedFailedIds.has(id));

  const checks = [
    {
      name: 'EU lawful sample bundle (36/36 PASS, real ML-DSA-87 + SLH-DSA-256s)',
      passed:
        euReport.ok === true &&
        euReport.verdict === 'ADMISSIBLE_VERIFIED' &&
        euReport.passedCount === 36 &&
        euReport.failedCount === 0,
      detail: `${euReport.verdict} (${euReport.passedCount}/${euReport.totalRules})`,
    },
    {
      name: 'US lawful sample bundle (36/36 PASS, real ML-DSA-87 + SLH-DSA-256s)',
      passed:
        usReport.ok === true &&
        usReport.verdict === 'ADMISSIBLE_VERIFIED' &&
        usReport.passedCount === 36 &&
        usReport.failedCount === 0,
      detail: `${usReport.verdict} (${usReport.passedCount}/${usReport.totalRules})`,
    },
    {
      name: 'Tampered bundle rejection (CV-007, CV-017, CV-025, CV-034)',
      passed:
        tamperedReport.ok === false &&
        tamperedReport.verdict === 'REJECTED_TAMPERED_OR_NONCOMPLIANT' &&
        allTamperCaught,
      detail: `${tamperedReport.verdict} (failed=${tamperedReport.failedCount}, caught=[${requiredTamperCatches.filter((id) => tamperedFailedIds.has(id)).join(', ')}])`,
    },
    {
      name: 'Forged random 4,627 B / 29,792 B PQC signatures rejected (CV-010, CV-011)',
      passed: !forgedReport.ok && forgedFailedIds.has('CV-010') && forgedFailedIds.has('CV-011'),
      detail: `${forgedReport.verdict} (caught=[${['CV-010', 'CV-011'].filter((id) => forgedFailedIds.has(id)).join(', ')}])`,
    },
    {
      name: 'OASIS SARIF 2.1.0 & CycloneDX 1.6 CBOM structure',
      passed:
        sarif.version === '2.1.0' &&
        Array.isArray(sarif.runs) &&
        sarif.runs[0]?.tool?.driver?.rules?.length === 36 &&
        sarif.runs[0]?.results?.length === tamperedReport.failedCount + tamperedReport.warningCount &&
        cbom.bomFormat === 'CycloneDX' &&
        cbom.specVersion === '1.6' &&
        cbom.components.length >= 4,
      detail: `sarif=${sarif.version} (rules=36), cbom=${cbom.specVersion} (components=${cbom.components.length})`,
    },
  ];

  const allPassed = checks.every((c) => c.passed);

  if (flags.json) {
    emitOutput(
      JSON.stringify(
        {
          ok: allPassed,
          package: PACKAGE_NAME,
          version: PACKAGE_VERSION,
          totalRules: CASE_VERIFY_RULES.length,
          checks,
        },
        null,
        2
      ),
      flags.out
    );
  } else {
    const lines = [
      `================================================================================`,
      `SYZYGY CASE-VERIFY SELF-TEST (${PACKAGE_NAME} v${PACKAGE_VERSION})`,
      `================================================================================`,
      ...checks.map((c) => `  [${c.passed ? 'PASS' : 'FAIL'}] ${c.name} -> ${c.detail}`),
      `--------------------------------------------------------------------------------`,
      `RESULT: ${allPassed ? `ALL SELF-TESTS PASSED (${checks.length}/${checks.length})` : 'SELF-TEST FAILED'}`,
      `================================================================================`,
    ];
    emitOutput(lines.join('\n'), flags.out);
  }

  return allPassed ? 0 : 1;
}

function handleSample(flags) {
  const jur = (flags.jurisdiction || 'EU').toUpperCase();
  if (jur !== 'EU' && jur !== 'US') {
    process.stderr.write(`Error: Invalid --jurisdiction "${flags.jurisdiction}". Expected EU or US.\n`);
    return 2;
  }
  const bundle = flags.tampered ? createSampleTamperedBundle() : createSampleValidBundle(jur);
  const rendered = JSON.stringify(bundle, null, 2);
  const written = emitOutput(rendered, flags.out);
  if (written && !flags.quiet) {
    process.stderr.write(
      `Generated ${flags.tampered ? 'tampered' : `valid ${jur}`} sample UCO/CASE 1.3+ bundle -> ${written}\n`
    );
  }
  return 0;
}

function handleRules(flags) {
  const family = flags.family ? String(flags.family).toUpperCase() : undefined;
  if (family && !RULE_FAMILIES.includes(family)) {
    process.stderr.write(
      `Error: Unknown --family "${flags.family}". Expected one of: ${RULE_FAMILIES.join(', ')}\n`
    );
    return 2;
  }
  const rules = listRulesByFamily(family);
  if (flags.json) {
    emitOutput(JSON.stringify({ totalRules: rules.length, rules }, null, 2), flags.out);
    return 0;
  }

  const lines = [
    `${PACKAGE_NAME} v${PACKAGE_VERSION} — Courtroom Verification Rules (${rules.length})`,
    '--------------------------------------------------------------------------------',
  ];
  for (const r of rules) {
    lines.push(`${r.id} [${r.severity.padEnd(8)}] (${r.family}) ${r.title}`);
    lines.push(`       Statutory Basis: ${r.statutoryBasis}`);
  }
  emitOutput(lines.join('\n'), flags.out);
  return 0;
}

function main() {
  const rawArgs = process.argv.slice(2);

  if (
    rawArgs.length === 0 ||
    rawArgs[0] === '--help' ||
    rawArgs[0] === '-h' ||
    rawArgs[0] === 'help'
  ) {
    process.stdout.write(HELP_TEXT);
    return 0;
  }

  if (
    rawArgs.length === 1 &&
    (rawArgs[0] === 'version' || rawArgs[0] === '--version' || rawArgs[0] === '-V')
  ) {
    process.stdout.write(`${PACKAGE_NAME} v${PACKAGE_VERSION}\n`);
    return 0;
  }

  // Allow global flags like `--license <file>` or `--quiet` before subcommand too
  const parsed = parseArgs(rawArgs);
  if (parsed.error) {
    process.stderr.write(`Error: ${parsed.error}\nRun \`syzygy-case-verify --help\` for usage.\n`);
    return 2;
  }

  const { flags, positionals } = parsed;
  if (flags.help) {
    process.stdout.write(HELP_TEXT);
    return 0;
  }
  if (flags.version) {
    process.stdout.write(`${PACKAGE_NAME} v${PACKAGE_VERSION}\n`);
    return 0;
  }

  const command = positionals[0];
  const restPos = positionals.slice(1);
  switch (command) {
    case 'verify':
      return handleVerify(restPos, flags);
    case 'selftest':
      return handleSelftest(flags);
    case 'sample':
      return handleSample(flags);
    case 'rules':
      return handleRules(flags);
    case 'version':
      process.stdout.write(`${PACKAGE_NAME} v${PACKAGE_VERSION}\n`);
      return 0;
    default:
      process.stderr.write(
        `Error: Unknown command "${command || ''}". Run \`syzygy-case-verify --help\` for usage.\n`
      );
      return 2;
  }
}

process.exitCode = main();

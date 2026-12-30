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
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({ pkgSlug: 'case-verify', starterSkuId: 'syz-pqc-radar-mtc-starter-mo', cliffSlug: 'cnsa2-cra-nis2-jan1', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @fileoverview Executable CLI for @syzygy-pqc/case-verify v1.0.0.
 * Zero external runtime dependencies — pure Node.js (>= 18) ESM built-ins only.
 *
 * Strictly lawful, warrant/consent-authorized, zero-exploit, court-admissible DFIR verification only.
 *
 * Commands:
 *   verify <file.json> [--json] [--sarif] [--strict] [--out <file>]
 *   selftest [--json]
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

import fs from 'node:fs';
import path from 'node:path';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PACKAGE_AUTHOR,
  RULE_FAMILIES,
  CASE_VERIFY_RULES,
  listRulesByFamily,
  verifyCaseBundle,
  createSampleValidBundle,
  createSampleTamperedBundle,
  formatSarif,
  formatTextReport,
} from '../src/index.mjs';

const HELP_TEXT = `${PACKAGE_NAME} v${PACKAGE_VERSION}
Zero-Dependency Open-Core Courtroom Evidence Verifier (UCO/CASE 1.3+ & Dual-PQC)
${PACKAGE_AUTHOR} | Apache-2.0 License
Strictly lawful, warrant/consent-authorized, zero-exploit verification only.

USAGE:
  syzygy-case-verify <command> [options]

COMMANDS:
  verify <file.json> [--json] [--sarif] [--strict] [--out <file>]
      Verify a UCO/CASE 1.3+ courtroom evidence bundle against all 36 deterministic rules.
  selftest [--json]
      Run built-in end-to-end self-verification (EU valid 36/36, US valid 36/36, tampered fail, SARIF 2.1.0).
  sample [--jurisdiction EU|US] [--tampered] [--out <file.json>]
      Emit a self-consistent lawful sample UCO/CASE 1.3+ bundle (default: EU).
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
  syzygy-case-verify verify exhibit-eu.case.json
  syzygy-case-verify verify exhibit-eu.case.json --sarif --out report.sarif --strict
  syzygy-case-verify rules --family DUAL_PQC_CRYPTO_SEAL --json
`;

const BOOLEAN_FLAGS = new Set(['json', 'sarif', 'strict', 'tampered', 'help', 'version']);
const VALUE_FLAGS = new Set(['jurisdiction', 'out', 'family']);

/**
 * Parse CLI arguments strictly so unknown flags return exit code 2.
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

/**
 * Write string content to file (--out) or stdout.
 * @param {string} content
 * @param {string | undefined} outPath
 */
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
  if (positionals.length !== 1) {
    process.stderr.write('Error: `verify` requires exactly one <file.json> argument.\n');
    return 2;
  }
  if (flags.json && flags.sarif) {
    process.stderr.write('Error: Cannot combine --json and --sarif simultaneously.\n');
    return 2;
  }

  const filePath = positionals[0];
  let raw;
  try {
    raw = fs.readFileSync(path.resolve(filePath), 'utf8');
  } catch (err) {
    process.stderr.write(`Error reading bundle "${filePath}": ${err.message}\n`);
    return 1;
  }

  let bundle;
  try {
    bundle = JSON.parse(raw);
  } catch (err) {
    process.stderr.write(`Error parsing JSON bundle "${filePath}": ${err.message}\n`);
    return 1;
  }

  const strict = Boolean(flags.strict);
  const report = verifyCaseBundle(bundle, { strict });

  let output;
  if (flags.sarif) {
    output = JSON.stringify(formatSarif(report, filePath), null, 2);
  } else if (flags.json) {
    output = JSON.stringify(report, null, 2);
  } else {
    output = formatTextReport(report);
  }

  const written = emitOutput(output, flags.out);
  if (written) {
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

  const euReport = verifyCaseBundle(euBundle, { strict: true });
  const usReport = verifyCaseBundle(usBundle, { strict: true });
  const tamperedReport = verifyCaseBundle(tamperedBundle, { strict: false });
  const sarif = formatSarif(tamperedReport, 'sample-tampered.case.json');

  const tamperedFailedIds = new Set(
    tamperedReport.findings.filter((f) => f.status === 'FAIL').map((f) => f.ruleId)
  );
  const requiredTamperCatches = ['CV-007', 'CV-017', 'CV-025', 'CV-034'];
  const allTamperCaught = requiredTamperCatches.every((id) => tamperedFailedIds.has(id));

  const checks = [
    {
      name: 'EU lawful sample bundle (36/36 PASS)',
      passed:
        euReport.ok === true &&
        euReport.verdict === 'ADMISSIBLE_VERIFIED' &&
        euReport.passedCount === 36 &&
        euReport.failedCount === 0,
      detail: `${euReport.verdict} (${euReport.passedCount}/${euReport.totalRules})`,
    },
    {
      name: 'US lawful sample bundle (36/36 PASS)',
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
      name: 'OASIS SARIF 2.1.0 output structure',
      passed:
        sarif.version === '2.1.0' &&
        Array.isArray(sarif.runs) &&
        sarif.runs[0]?.tool?.driver?.rules?.length === 36 &&
        sarif.runs[0]?.results?.length === tamperedReport.failedCount + tamperedReport.warningCount,
      detail: `version=${sarif.version}, rules=${sarif.runs[0]?.tool?.driver?.rules?.length}, results=${sarif.runs[0]?.results?.length}`,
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
      `RESULT: ${allPassed ? 'ALL SELF-TESTS PASSED (4/4)' : 'SELF-TEST FAILED'}`,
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
  if (written) {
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

  const command = rawArgs[0];
  const parsed = parseArgs(rawArgs.slice(1));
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

  switch (command) {
    case 'verify':
      return handleVerify(positionals, flags);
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
        `Error: Unknown command "${command}". Run \`syzygy-case-verify --help\` for usage.\n`
      );
      return 2;
  }
}

process.exitCode = main();

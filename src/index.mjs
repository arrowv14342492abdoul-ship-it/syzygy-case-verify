/**
 * @fileoverview Unified public ESM entry point for @syzygy-pqc/case-verify v1.1.0.
 * Pure Node.js (>= 22) ESM with 1 audited runtime dependency (`@noble/post-quantum`
 * for real FIPS 204 ML-DSA-87 and FIPS 205 SLH-DSA-256s cryptographic verification).
 * Strictly lawful, warrant/consent-authorized, zero-exploit courtroom DFIR verification only.
 *
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

export {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PACKAGE_AUTHOR,
  REPO_URL,
  DUAL_HASH_DOMAIN_SEPARATOR,
  ML_DSA_87_SIGNATURE_BYTES,
  ML_DSA_87_PUBLIC_KEY_BYTES,
  SLH_DSA_256S_SIGNATURE_BYTES,
  SLH_DSA_256S_PUBLIC_KEY_BYTES,
  RULE_FAMILIES,
  RULE_FAMILY_METADATA,
  CASE_VERIFY_RULES,
  getRuleById,
  listRulesByFamily,
} from './rules.mjs';

export {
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
} from './verifier.mjs';

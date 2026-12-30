/**
 * @fileoverview Core verification engine, real FIPS 204/205 Dual-PQC & RFC 6962 Merkle proof verifier,
 * EU/US lawful sample bundle generators, tampered fixture generator, SARIF 2.1.0, CycloneDX 1.6 CBOM,
 * and plain-text courtroom report formatter for @syzygy-pqc/case-verify v1.1.0.
 *
 * Strictly lawful, warrant/consent-authorized, zero-exploit, court-admissible DFIR verification only.
 * Node.js (>= 22) ESM with 1 audited runtime dependency (`@noble/post-quantum` for real FIPS 204/205 verification).
 *
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

import crypto from 'node:crypto';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_256s, slh_dsa_shake_256s } from '@noble/post-quantum/slh-dsa.js';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PACKAGE_AUTHOR,
  REPO_URL,
  RULE_FAMILIES,
  RULE_FAMILY_METADATA,
  DUAL_HASH_DOMAIN_SEPARATOR,
  ML_DSA_87_SIGNATURE_BYTES,
  ML_DSA_87_PUBLIC_KEY_BYTES,
  SLH_DSA_256S_SIGNATURE_BYTES,
  SLH_DSA_256S_PUBLIC_KEY_BYTES,
  CASE_VERIFY_RULES,
} from './rules.mjs';
import { PRECOMPUTED_SAMPLE_PQC_SEALS } from './samplePqcSeals.mjs';

const HEX_128_RE = /^[0-9a-f]{128}$/i;
const UUID_V1_V5_RE =
  /[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}/i;

const REFERENCE_FIELDS = new Set([
  'object',
  'result',
  'performer',
  'instrument',
  'provenanceRecord',
  'parentAction',
  'previousAction',
  'environment',
  'location',
  'targetDevice',
  'sourceNode',
  'nodeId',
]);

// ===========================================================================
// Canonical JSON & Cryptographic Primitives (Pure node:crypto)
// ===========================================================================

/**
 * Recursively sort object keys and serialize to deterministic compact UTF-8 JSON.
 * Throws if any non-finite number (NaN, Infinity, -Infinity) is encountered.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalizeJson(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error(`Non-finite number encountered in canonical JSON: ${String(value)}`);
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (t === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    const parts = value.map((item) => (item === undefined ? 'null' : canonicalizeJson(item)));
    return `[${parts.join(',')}]`;
  }
  if (t === 'object') {
    const keys = Object.keys(value).sort();
    const entries = [];
    for (const k of keys) {
      const v = value[k];
      if (v === undefined) continue;
      entries.push(`${JSON.stringify(k)}:${canonicalizeJson(v)}`);
    }
    return `{${entries.join(',')}}`;
  }
  throw new Error(`Unsupported value type in canonical JSON: ${t}`);
}

/**
 * Return a shallow copy of payloadObj excluding signature/receipt envelope fields.
 * @param {object} payloadObj
 * @returns {object}
 */
function stripSignatureEnvelope(payloadObj) {
  if (!payloadObj || typeof payloadObj !== 'object' || Array.isArray(payloadObj)) {
    throw new Error('Payload must be a non-null JSON object');
  }
  const unsigned = {};
  for (const key of Object.keys(payloadObj)) {
    if (key === 'signatures' || key === 'verificationReceipt') continue;
    unsigned[key] = payloadObj[key];
  }
  return unsigned;
}

/**
 * Compute deterministic Dual-Family cryptographic digests (SHA-512, SHA3-512, and
 * length-extension-safe SHA3-512 outer sponge dual-combiner) over canonical sorted-key JSON,
 * excluding top-level `signatures` and `verificationReceipt` fields.
 *
 * @param {object} payloadObj
 * @returns {{
 *   sha512: string,
 *   sha3_512: string,
 *   dualCombiner: string,
 *   domainSeparator: string,
 *   canonicalByteLength: number
 * }}
 */
export function computeDualDigest(payloadObj) {
  const unsigned = stripSignatureEnvelope(payloadObj);
  const canonicalStr = canonicalizeJson(unsigned);
  const canonicalBuf = Buffer.from(canonicalStr, 'utf8');

  const sha512Buf = crypto.createHash('sha512').update(canonicalBuf).digest();
  const sha3_512Buf = crypto.createHash('sha3-512').update(canonicalBuf).digest();

  const dualCombiner = crypto
    .createHash('sha3-512')
    .update(Buffer.from(`${DUAL_HASH_DOMAIN_SEPARATOR}:`, 'utf8'))
    .update(sha512Buf)
    .update(Buffer.from(':', 'utf8'))
    .update(sha3_512Buf)
    .digest('hex');

  return {
    sha512: sha512Buf.toString('hex'),
    sha3_512: sha3_512Buf.toString('hex'),
    dualCombiner,
    domainSeparator: DUAL_HASH_DOMAIN_SEPARATOR,
    canonicalByteLength: canonicalBuf.length,
  };
}

/**
 * Compute domain-separated SHA3-512 Merkle leaf hash from a 128-hex artifact digest.
 * @param {string} artifactHashHex
 * @returns {string}
/**
 * Compute RFC 6962 single-byte domain-separated SHA3-512 leaf hash:
 *   SHA3-512(0x00 || raw_artifact_digest_utf8)
 * @param {string} artifactHashHex
 * @returns {string}
 */
export function computeMerkleLeafHash(artifactHashHex) {
  return crypto
    .createHash('sha3-512')
    .update(Buffer.from([0x00]))
    .update(String(artifactHashHex).toLowerCase(), 'utf8')
    .digest('hex');
}

function hashMerkleInternalNode(leftHex, rightHex) {
  return crypto
    .createHash('sha3-512')
    .update(Buffer.from([0x01]))
    .update(Buffer.from(leftHex.toLowerCase(), 'hex'))
    .update(Buffer.from(rightHex.toLowerCase(), 'hex'))
    .digest('hex');
}

/**
 * Compute the exact expected sequence of sibling positions ('left' | 'right')
 * for a given (leafIndex, treeSize) in an RFC 6962 binary Merkle tree.
 * @param {number} leafIndex
 * @param {number} treeSize
 * @returns {Array<'left' | 'right'>}
 */
function expectedAuditPositions(leafIndex, treeSize) {
  const positions = [];
  let idx = leafIndex;
  let sz = treeSize;
  while (sz > 1) {
    if (idx % 2 === 1) {
      positions.push('left');
    } else if (idx + 1 < sz) {
      positions.push('right');
    }
    idx = Math.floor(idx / 2);
    sz = Math.ceil(sz / 2);
  }
  return positions;
}

/**
 * Compute RFC 6962 (0x01 internal node prefix) SHA3-512 binary Merkle root from leafHash + auditPath.
 * Optionally enforces strict (leafIndex, treeSize) position & depth binding when provided.
 * @param {string} leafHashHex
 * @param {Array<{ position: 'left' | 'right', hash: string }>} auditPath
 * @param {{ leafIndex?: number, treeSize?: number }} [bounds]
 * @returns {string}
 */
export function computeMerkleRoot(leafHashHex, auditPath, bounds = undefined) {
  if (typeof leafHashHex !== 'string' || !HEX_128_RE.test(leafHashHex)) {
    throw new Error('Invalid 128-hex Merkle leafHash');
  }
  if (!Array.isArray(auditPath)) {
    throw new Error('Merkle auditPath must be an array');
  }
  let expectedPos = null;
  if (bounds && bounds.treeSize !== undefined && bounds.leafIndex !== undefined) {
    if (!Number.isInteger(bounds.treeSize) || bounds.treeSize < 1) {
      throw new Error(`Invalid Merkle treeSize: ${String(bounds.treeSize)}`);
    }
    if (!Number.isInteger(bounds.leafIndex) || bounds.leafIndex < 0 || bounds.leafIndex >= bounds.treeSize) {
      throw new Error(`Invalid Merkle leafIndex ${String(bounds.leafIndex)} for treeSize=${bounds.treeSize}`);
    }
    expectedPos = expectedAuditPositions(bounds.leafIndex, bounds.treeSize);
    if (auditPath.length !== expectedPos.length) {
      throw new Error(
        `Merkle auditPath depth mismatch: expected ${expectedPos.length} step(s) for (leafIndex=${bounds.leafIndex}, treeSize=${bounds.treeSize}), got ${auditPath.length}`,
      );
    }
  }

  let current = leafHashHex.toLowerCase();
  for (let i = 0; i < auditPath.length; i += 1) {
    const step = auditPath[i];
    if (!step || (step.position !== 'left' && step.position !== 'right')) {
      throw new Error('Invalid Merkle auditPath step position (expected "left" or "right")');
    }
    if (expectedPos && step.position !== expectedPos[i]) {
      throw new Error(
        `Merkle auditPath step[${i}] position mismatch for (leafIndex=${bounds.leafIndex}, treeSize=${bounds.treeSize}): expected "${expectedPos[i]}", got "${step.position}"`,
      );
    }
    if (typeof step.hash !== 'string' || !HEX_128_RE.test(step.hash)) {
      throw new Error('Invalid 128-hex sibling hash in Merkle auditPath');
    }
    const sibling = step.hash.toLowerCase();
    const left = step.position === 'left' ? sibling : current;
    const right = step.position === 'left' ? current : sibling;
    current = hashMerkleInternalNode(left, right);
  }
  return current;
}

/**
 * Full RFC 6962 inclusion proof verification strictly binding leafHash, auditPath,
 * (leafIndex, treeSize) bit-positions, and expectedRootHex.
 */
export function verifyMerkleInclusion(leafHashHex, auditPath, leafIndex, treeSize, expectedRootHex) {
  try {
    const computedRoot = computeMerkleRoot(leafHashHex, auditPath, { leafIndex, treeSize });
    const valid = timingSafeHexEqual(computedRoot, expectedRootHex);
    return { valid, computedRoot, error: valid ? null : 'Computed Merkle root does not match expected rootHash.' };
  } catch (err) {
    return { valid: false, computedRoot: null, error: err instanceof Error ? err.message : String(err) };
  }
}

/**
 * Build a complete RFC 6962 (0x01 internal node) SHA3-512 binary Merkle tree and return root + auditPath.
 * Unpaired rightmost nodes carry up cleanly without dummy leaf duplication.
 * @param {string[]} leafHashes
 * @param {number} targetIndex
 */
function buildMerkleProof(leafHashes, targetIndex) {
  let level = leafHashes.map((h) => h.toLowerCase());
  let idx = targetIndex;
  const auditPath = [];

  while (level.length > 1) {
    const isRight = idx % 2 === 1;
    if (isRight) {
      auditPath.push({ position: 'left', hash: level[idx - 1] });
    } else if (idx + 1 < level.length) {
      auditPath.push({ position: 'right', hash: level[idx + 1] });
    }

    const nextLevel = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        nextLevel.push(hashMerkleInternalNode(level[i], level[i + 1]));
      } else {
        nextLevel.push(level[i]);
      }
    }
    level = nextLevel;
    idx = Math.floor(idx / 2);
  }

  return {
    rootHash: level[0],
    leafHash: leafHashes[targetIndex].toLowerCase(),
    leafIndex: targetIndex,
    treeSize: leafHashes.length,
    auditPath,
  };
}

/**
 * Timing-safe comparison for 128-hex (512-bit) digest strings.
 * @param {unknown} a
 * @param {unknown} b
 * @returns {boolean}
 */
function timingSafeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (!HEX_128_RE.test(a) || !HEX_128_RE.test(b)) return false;
  const bufA = Buffer.from(a.toLowerCase(), 'utf8');
  const bufB = Buffer.from(b.toLowerCase(), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Domain-separated signing message bytes bound to the bundle's recomputed dualCombiner.
 * @param {string} dualCombinerHex
 * @returns {Uint8Array}
 */
function buildPqcSigningMessage(dualCombinerHex) {
  return new TextEncoder().encode(`SYZYGY-CASE-VERIFY-PQC-V1:${String(dualCombinerHex).toLowerCase()}`);
}

/**
 * Generate real FIPS 204 ML-DSA-87 & FIPS 205 SLH-DSA-SHAKE-256s keypairs via @noble/post-quantum.
 * @param {string} [seedPrefix] Optional deterministic seed prefix for reproducible testing.
 */
export function generateDualPqcKeyPair(seedPrefix) {
  let mlSeed;
  let slhSeed;
  if (typeof seedPrefix === 'string' && seedPrefix.length > 0) {
    mlSeed = new Uint8Array(crypto.createHash('sha256').update(`${seedPrefix}:ml-dsa-87`).digest());
    slhSeed = new Uint8Array(
      Buffer.concat([
        crypto.createHash('sha256').update(`${seedPrefix}:slh-dsa:1`).digest(),
        crypto.createHash('sha256').update(`${seedPrefix}:slh-dsa:2`).digest(),
        crypto.createHash('sha256').update(`${seedPrefix}:slh-dsa:3`).digest(),
      ]),
    );
  }
  const mlDsa87 = mlSeed ? ml_dsa87.keygen(mlSeed) : ml_dsa87.keygen();
  const slhDsa256s = slhSeed ? slh_dsa_shake_256s.keygen(slhSeed) : slh_dsa_shake_256s.keygen();
  return { mlDsa87, slhDsa256s };
}

/**
 * Strictly decode base64 string into Buffer, rejecting invalid characters.
 * @param {unknown} b64
 * @returns {Buffer | null}
 */
function strictDecodeBase64(b64) {
  if (typeof b64 !== 'string' || b64.length === 0) return null;
  const clean = b64.replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(clean) || clean.length % 4 !== 0) return null;
  return Buffer.from(clean, 'base64');
}

/**
 * Count distinct byte values in a Buffer to detect trivial all-zero or repeated stubs.
 * @param {Buffer} buf
 * @returns {number}
 */
function countDistinctBytes(buf) {
  const seen = new Uint8Array(256);
  let count = 0;
  for (let i = 0; i < buf.length; i += 1) {
    const b = buf[i];
    if (seen[b] === 0) {
      seen[b] = 1;
      count += 1;
    }
  }
  return count;
}

/**
 * Parse a semantic version string (e.g., "1.3.0" or "3.3") and compare >= (maj, min, pat).
 * @param {unknown} versionStr
 * @param {number} minMajor
 * @param {number} minMinor
 * @param {number} [minPatch=0]
 * @returns {boolean}
 */
function isSemverAtLeast(versionStr, minMajor, minMinor, minPatch = 0) {
  if (typeof versionStr !== 'string') return false;
  const match = versionStr.trim().match(/^v?(\d+)\.(\d+)(?:\.(\d+))?/);
  if (!match) return false;
  const maj = Number(match[1]);
  const min = Number(match[2]);
  const pat = Number(match[3] || 0);
  if (maj !== minMajor) return maj > minMajor;
  if (min !== minMinor) return min > minMinor;
  return pat >= minPatch;
}

/**
 * Parse an ISO-8601 UTC timestamp into epoch ms, returning null if invalid.
 * @param {unknown} ts
 * @returns {number | null}
 */
function parseIsoUtc(ts) {
  if (typeof ts !== 'string' || ts.trim().length < 10) return null;
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(ts.trim())) {
    return null;
  }
  const ms = Date.parse(ts);
  return Number.isFinite(ms) ? ms : null;
}

/**
 * Normalize a JSON-LD node's @type field into an array of strings.
 * @param {object} node
 * @returns {string[]}
 */
function getNodeTypes(node) {
  if (!node || typeof node !== 'object') return [];
  const raw = node['@type'];
  if (typeof raw === 'string') return [raw];
  if (Array.isArray(raw)) return raw.filter((t) => typeof t === 'string');
  return [];
}

/**
 * Extract string or { "@id": "..." } references from a node property.
 * @param {unknown} val
 * @returns {string[]}
 */
function extractRefIds(val) {
  if (typeof val === 'string') return [val];
  if (Array.isArray(val)) {
    const out = [];
    for (const item of val) {
      out.push(...extractRefIds(item));
    }
    return out;
  }
  if (val && typeof val === 'object' && typeof val['@id'] === 'string') {
    return [val['@id']];
  }
  return [];
}

/**
 * Helper to check if a value is a non-empty trimmed string.
 * @param {unknown} v
 * @returns {boolean}
 */
function isNonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}

// ===========================================================================
// 36 Rule Evaluators (CV-001 through CV-036)
// ===========================================================================

function buildRuleEvaluators(bundle, ctx) {
  const graph = Array.isArray(bundle?.['@graph']) ? bundle['@graph'] : [];
  const nodeMap = ctx.nodeMap;

  const actions = graph.filter((n) =>
    getNodeTypes(n).some((t) => t === 'case-investigation:InvestigativeAction' || t.endsWith(':InvestigativeAction'))
  );
  const observables = graph.filter((n) =>
    getNodeTypes(n).some(
      (t) =>
        t === 'uco-observable:ObservableObject' ||
        t === 'uco-observable:File' ||
        t === 'uco-observable:MobileDevice' ||
        t.startsWith('uco-observable:')
    )
  );
  const provenanceRecords = graph.filter((n) =>
    getNodeTypes(n).some((t) => t === 'case-investigation:ProvenanceRecord' || t.endsWith(':ProvenanceRecord'))
  );

  return {
    // -----------------------------------------------------------------------
    // Family 1: UCO_CASE_PROVENANCE (CV-001..CV-006)
    // -----------------------------------------------------------------------
    'CV-001': () => {
      const rawCtx = bundle?.['@context'];
      const ctxStr = rawCtx ? JSON.stringify(rawCtx) : '';
      const hasCaseIri = ctxStr.includes('ontology.caseontology.org/case');
      const hasUcoIri = ctxStr.includes('ontology.unifiedcyberontology.org/uco');
      const caseVerOk = isSemverAtLeast(bundle?.caseVersion, 1, 3, 0);
      const ucoVerOk = isSemverAtLeast(bundle?.ucoVersion, 1, 3, 0);
      const hasGraph = Array.isArray(bundle?.['@graph']) && bundle['@graph'].length > 0;

      if (hasCaseIri && hasUcoIri && caseVerOk && ucoVerOk && hasGraph) {
        return {
          status: 'PASS',
          evidence: `UCO ${bundle.ucoVersion} / CASE ${bundle.caseVersion} JSON-LD @context validated with ${graph.length} @graph nodes.`,
        };
      }
      const missing = [];
      if (!hasCaseIri) missing.push('CASE @context IRI');
      if (!hasUcoIri) missing.push('UCO @context IRI');
      if (!caseVerOk) missing.push(`caseVersion>=1.3.0 (got ${String(bundle?.caseVersion)})`);
      if (!ucoVerOk) missing.push(`ucoVersion>=1.3.0 (got ${String(bundle?.ucoVersion)})`);
      if (!hasGraph) missing.push('non-empty @graph array');
      return {
        status: 'FAIL',
        evidence: `Invalid UCO/CASE 1.3+ JSON-LD header; missing/invalid: ${missing.join(', ')}.`,
      };
    },

    'CV-002': () => {
      if (graph.length === 0) {
        return { status: 'FAIL', evidence: 'Empty or missing @graph; no UUID nodes to validate.' };
      }
      const seen = new Set();
      const duplicates = [];
      const badIds = [];
      for (let i = 0; i < graph.length; i += 1) {
        const id = graph[i]?.['@id'];
        if (!isNonEmptyString(id) || !UUID_V1_V5_RE.test(id)) {
          badIds.push(`@graph[${i}]:${String(id)}`);
          continue;
        }
        if (seen.has(id)) duplicates.push(id);
        seen.add(id);
      }

      const dangling = [];
      const inspectRefs = (obj, sourceId) => {
        if (!obj || typeof obj !== 'object') return;
        for (const [k, v] of Object.entries(obj)) {
          if (k === '@id') continue;
          if (REFERENCE_FIELDS.has(k)) {
            for (const ref of extractRefIds(v)) {
              if ((ref.startsWith('kb:') || ref.startsWith('urn:uuid:')) && !seen.has(ref)) {
                dangling.push(`${sourceId}.${k}->${ref}`);
              }
            }
          } else if (Array.isArray(v)) {
            for (const item of v) {
              if (item && typeof item === 'object') inspectRefs(item, sourceId);
            }
          } else if (v && typeof v === 'object') {
            inspectRefs(v, sourceId);
          }
        }
      };

      for (const node of graph) {
        inspectRefs(node, node?.['@id'] || 'unknown');
      }

      if (badIds.length === 0 && duplicates.length === 0 && dangling.length === 0) {
        return {
          status: 'PASS',
          evidence: `All ${seen.size} @graph nodes hold unique RFC 4122 UUIDs with zero dangling references.`,
        };
      }
      const issues = [];
      if (badIds.length) issues.push(`invalid UUIDs (${badIds.slice(0, 3).join(', ')})`);
      if (duplicates.length) issues.push(`duplicate @ids (${duplicates.slice(0, 3).join(', ')})`);
      if (dangling.length) issues.push(`dangling refs (${dangling.slice(0, 3).join(', ')})`);
      return {
        status: 'FAIL',
        evidence: `Graph reference integrity failed: ${issues.join('; ')}.`,
      };
    },

    'CV-003': () => {
      if (actions.length === 0) {
        return {
          status: 'FAIL',
          evidence: 'No case-investigation:InvestigativeAction nodes present in @graph.',
        };
      }
      const parsed = [];
      for (const act of actions) {
        const startMs = parseIsoUtc(act.startTime);
        const endMs = parseIsoUtc(act.endTime);
        if (startMs === null || endMs === null) {
          return {
            status: 'FAIL',
            evidence: `InvestigativeAction ${act['@id']} has missing or invalid ISO-8601 UTC startTime/endTime.`,
          };
        }
        if (startMs > endMs) {
          return {
            status: 'FAIL',
            evidence: `InvestigativeAction ${act['@id']} violates startTime <= endTime (${act.startTime} > ${act.endTime}).`,
          };
        }
        parsed.push({ act, startMs, endMs });
      }

      const byId = new Map(parsed.map((p) => [p.act['@id'], p]));
      for (const entry of parsed) {
        const prevRefs = extractRefIds(entry.act.previousAction);
        for (const prevId of prevRefs) {
          const prev = byId.get(prevId);
          if (prev && prev.endMs > entry.startMs) {
            return {
              status: 'FAIL',
              evidence: `Temporal reversal detected: ${prevId} endTime (${prev.act.endTime}) > ${entry.act['@id']} startTime (${entry.act.startTime}).`,
            };
          }
        }
      }

      const ordered = parsed
        .filter((p) => Number.isInteger(p.act.sequenceOrder))
        .sort((a, b) => a.act.sequenceOrder - b.act.sequenceOrder);
      for (let i = 1; i < ordered.length; i += 1) {
        if (ordered[i - 1].startMs > ordered[i].startMs || ordered[i - 1].endMs > ordered[i].endMs) {
          return {
            status: 'FAIL',
            evidence: `Non-monotonic sequenceOrder between ${ordered[i - 1].act['@id']} and ${ordered[i].act['@id']}.`,
          };
        }
      }

      return {
        status: 'PASS',
        evidence: `${actions.length} InvestigativeAction nodes verified with strictly monotonic UTC timelines.`,
      };
    },

    'CV-004': () => {
      if (actions.length === 0) {
        return { status: 'FAIL', evidence: 'No InvestigativeAction nodes to verify examiner/tool binding.' };
      }
      for (const act of actions) {
        const performerIds = extractRefIds(act.performer);
        const instrumentIds = extractRefIds(act.instrument);
        const validPerformer = performerIds.some((id) => {
          const p = nodeMap.get(id);
          return (
            p &&
            getNodeTypes(p).some((t) => t.endsWith(':Person')) &&
            isNonEmptyString(p.name) &&
            isNonEmptyString(p.badgeOrAccreditationId) &&
            isNonEmptyString(p.organization)
          );
        });
        const validInstrument = instrumentIds.some((id) => {
          const tool = nodeMap.get(id);
          return (
            tool &&
            getNodeTypes(tool).some((t) => t.endsWith(':Tool') || t.endsWith(':Device')) &&
            isNonEmptyString(tool.vendor) &&
            isNonEmptyString(tool.name) &&
            isNonEmptyString(tool.version)
          );
        });
        if (!validPerformer || !validInstrument) {
          return {
            status: 'FAIL',
            evidence: `Action ${act['@id']} missing valid ${!validPerformer ? 'examiner (uco-identity:Person)' : ''}${!validPerformer && !validInstrument ? ' and ' : ''}${!validInstrument ? 'instrument (uco-tool:Tool)' : ''}.`,
          };
        }
      }
      return {
        status: 'PASS',
        evidence: `All ${actions.length} InvestigativeAction nodes bind resolved examiner identities and versioned forensic instruments.`,
      };
    },

    'CV-005': () => {
      if (observables.length === 0 || provenanceRecords.length === 0) {
        return {
          status: 'FAIL',
          evidence: `Insufficient provenance lineage (observables=${observables.length}, provenanceRecords=${provenanceRecords.length}).`,
        };
      }
      const covered = new Set();
      for (const rec of provenanceRecords) {
        if (!isNonEmptyString(rec.exhibitNumber)) {
          return {
            status: 'FAIL',
            evidence: `ProvenanceRecord ${rec['@id']} missing exhibitNumber.`,
          };
        }
        const objs = extractRefIds(rec.object);
        if (objs.length === 0) {
          return {
            status: 'FAIL',
            evidence: `ProvenanceRecord ${rec['@id']} references zero observable objects.`,
          };
        }
        for (const oid of objs) covered.add(oid);
      }
      const uncovered = observables.filter((o) => !covered.has(o['@id'])).map((o) => o['@id']);
      if (uncovered.length > 0) {
        return {
          status: 'FAIL',
          evidence: `Observable artifact(s) lack ProvenanceRecord lineage: ${uncovered.join(', ')}.`,
        };
      }
      return {
        status: 'PASS',
        evidence: `All ${observables.length} observable artifacts trace cleanly through ${provenanceRecords.length} ProvenanceRecord exhibit node(s).`,
      };
    },

    'CV-006': () => {
      const ser = bundle?.serialization;
      const validProfile =
        ser?.canonicalProfile === 'RFC8785-JCS' ||
        ser?.canonicalProfile === 'SYZYGY-SORTED-KEYS-UTF8-V1';
      if (!validProfile || ser?.utf8Normalized !== true) {
        return {
          status: 'FAIL',
          evidence: `Missing or unsupported canonicalSerialization profile (got ${String(ser?.canonicalProfile)}, utf8Normalized=${String(ser?.utf8Normalized)}).`,
        };
      }
      try {
        const unsigned = stripSignatureEnvelope(bundle);
        const first = canonicalizeJson(unsigned);
        const second = canonicalizeJson(JSON.parse(first));
        if (first !== second) {
          return {
            status: 'FAIL',
            evidence: 'Canonical JSON re-serialization was not idempotent.',
          };
        }
        return {
          status: 'PASS',
          evidence: `Canonical serialization (${ser.canonicalProfile}, ${Buffer.byteLength(first, 'utf8')} bytes UTF-8) verified bit-exact idempotent.`,
        };
      } catch (err) {
        return {
          status: 'FAIL',
          evidence: `Canonical JSON serialization error: ${err.message}`,
        };
      }
    },

    // -----------------------------------------------------------------------
    // Family 2: DUAL_PQC_CRYPTO_SEAL (CV-007..CV-012)
    // -----------------------------------------------------------------------
    'CV-007': () => {
      const expected = bundle?.signatures?.digests?.sha512;
      const computed = ctx.computedDigests?.sha512;
      if (computed && timingSafeHexEqual(expected, computed)) {
        return {
          status: 'PASS',
          evidence: `Recomputed SHA-512 matches sealed digest (${computed.slice(0, 24)}...).`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `SHA-512 digest mismatch: sealed=${String(expected).slice(0, 24)}... vs recomputed=${String(computed).slice(0, 24)}....`,
      };
    },

    'CV-008': () => {
      const expected = bundle?.signatures?.digests?.sha3_512;
      const computed = ctx.computedDigests?.sha3_512;
      if (computed && timingSafeHexEqual(expected, computed)) {
        return {
          status: 'PASS',
          evidence: `Recomputed SHA3-512 matches sealed digest (${computed.slice(0, 24)}...).`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `SHA3-512 digest mismatch: sealed=${String(expected).slice(0, 24)}... vs recomputed=${String(computed).slice(0, 24)}....`,
      };
    },

    'CV-009': () => {
      const sep = bundle?.signatures?.digests?.domainSeparator;
      const expected = bundle?.signatures?.digests?.dualCombiner;
      const computed = ctx.computedDigests?.dualCombiner;
      if (
        sep === DUAL_HASH_DOMAIN_SEPARATOR &&
        computed &&
        timingSafeHexEqual(expected, computed)
      ) {
        return {
          status: 'PASS',
          evidence: `Dual-Hash domain combiner (${DUAL_HASH_DOMAIN_SEPARATOR}) matches recomputed SHA3-512 outer sponge (${computed.slice(0, 24)}...).`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `Dual-Hash combiner mismatch (domainSeparator=${String(sep)}, expected=${String(expected).slice(0, 24)}..., recomputed=${String(computed).slice(0, 24)}...).`,
      };
    },

    'CV-010': () => {
      const ml = bundle?.signatures?.mlDsa87;
      if (!ml || typeof ml !== 'object') {
        return { status: 'FAIL', evidence: 'Missing signatures.mlDsa87 FIPS 204 ML-DSA-87 seal.' };
      }
      const algoOk = /^(FIPS-204-)?ML-DSA-87$/i.test(String(ml.algorithm || ''));
      const stdOk = ml.nistStandard === 'FIPS 204' && ml.securityCategory === 5;
      const sigBuf = strictDecodeBase64(ml.signatureBase64);
      const pkBuf = strictDecodeBase64(ml.publicKeyBase64);
      const sigLenOk = sigBuf !== null && sigBuf.length === ML_DSA_87_SIGNATURE_BYTES;
      const pkLenOk = pkBuf !== null && pkBuf.length === ML_DSA_87_PUBLIC_KEY_BYTES;
      const pkFp = pkBuf ? crypto.createHash('sha3-512').update(pkBuf).digest('hex') : null;
      const sigFp = sigBuf ? crypto.createHash('sha3-512').update(sigBuf).digest('hex') : null;
      const pkFpOk = pkFp !== null && timingSafeHexEqual(ml.publicKeyFingerprintSha3_512, pkFp);
      const sigFpOk = sigFp !== null && timingSafeHexEqual(ml.signatureSha3_512, sigFp);
      const digestBound =
        ctx.computedDigests && timingSafeHexEqual(ml.signedDigest, ctx.computedDigests.dualCombiner);

      let cryptoSigValid = false;
      let cryptoError = null;
      if (sigLenOk && pkLenOk && digestBound) {
        try {
          const msgBytes = buildPqcSigningMessage(ctx.computedDigests.dualCombiner);
          cryptoSigValid = ml_dsa87.verify(new Uint8Array(sigBuf), msgBytes, new Uint8Array(pkBuf));
        } catch (err) {
          cryptoError = err instanceof Error ? err.message : String(err);
        }
      }

      if (
        algoOk &&
        stdOk &&
        isNonEmptyString(ml.keyId) &&
        sigLenOk &&
        pkLenOk &&
        pkFpOk &&
        sigFpOk &&
        digestBound &&
        cryptoSigValid
      ) {
        return {
          status: 'PASS',
          evidence: `FIPS 204 ML-DSA-87 cryptographically verified via @noble/post-quantum (${ML_DSA_87_SIGNATURE_BYTES} B sig, ${ML_DSA_87_PUBLIC_KEY_BYTES} B pk, keyId=${ml.keyId}).`,
        };
      }
      const reasons = [];
      if (!algoOk || !stdOk) reasons.push('algorithm/FIPS-204 Category 5 metadata invalid');
      if (!isNonEmptyString(ml.keyId)) reasons.push('missing keyId');
      if (!sigLenOk) reasons.push(`signature length=${sigBuf ? sigBuf.length : 'invalid'} (expected ${ML_DSA_87_SIGNATURE_BYTES} B)`);
      if (!pkLenOk) reasons.push(`publicKey length=${pkBuf ? pkBuf.length : 'invalid'} (expected ${ML_DSA_87_PUBLIC_KEY_BYTES} B)`);
      if (!pkFpOk) reasons.push('publicKey SHA3-512 fingerprint mismatch');
      if (!sigFpOk) reasons.push('signature SHA3-512 fingerprint mismatch');
      if (!digestBound) reasons.push('signedDigest does not match recomputed dualCombiner');
      if (sigLenOk && pkLenOk && digestBound && !cryptoSigValid) {
        reasons.push(cryptoError ? `ML-DSA-87 verify error (${cryptoError})` : 'ML-DSA-87 cryptographic signature verification FAILED');
      }
      return {
        status: 'FAIL',
        evidence: `FIPS 204 ML-DSA-87 verification failed: ${reasons.join('; ')}.`,
      };
    },

    'CV-011': () => {
      const slh = bundle?.signatures?.slhDsa256s;
      if (!slh || typeof slh !== 'object') {
        return {
          status: 'FAIL',
          evidence: 'Missing signatures.slhDsa256s FIPS 205 SLH-DSA-256s archival seal.',
        };
      }
      const algoStr = String(slh.algorithm || '');
      const algoOk = /^(FIPS-205-)?SLH-DSA-(SHAKE-|SHA2-)?256s$/i.test(algoStr);
      const stdOk = slh.nistStandard === 'FIPS 205' && slh.securityCategory === 5;
      const sigBuf = strictDecodeBase64(slh.signatureBase64);
      const pkBuf = strictDecodeBase64(slh.publicKeyBase64);
      const sigLenOk = sigBuf !== null && sigBuf.length === SLH_DSA_256S_SIGNATURE_BYTES;
      const pkLenOk = pkBuf !== null && pkBuf.length === SLH_DSA_256S_PUBLIC_KEY_BYTES;
      const pkFp = pkBuf ? crypto.createHash('sha3-512').update(pkBuf).digest('hex') : null;
      const sigFp = sigBuf ? crypto.createHash('sha3-512').update(sigBuf).digest('hex') : null;
      const pkFpOk = pkFp !== null && timingSafeHexEqual(slh.publicKeyFingerprintSha3_512, pkFp);
      const sigFpOk = sigFp !== null && timingSafeHexEqual(slh.signatureSha3_512, sigFp);
      const digestBound =
        ctx.computedDigests && timingSafeHexEqual(slh.signedDigest, ctx.computedDigests.dualCombiner);

      let cryptoSigValid = false;
      let cryptoError = null;
      if (algoOk && sigLenOk && pkLenOk && digestBound) {
        try {
          const msgBytes = buildPqcSigningMessage(ctx.computedDigests.dualCombiner);
          const verifierImpl = /SHA2-/i.test(algoStr) ? slh_dsa_sha2_256s : slh_dsa_shake_256s;
          cryptoSigValid = verifierImpl.verify(new Uint8Array(sigBuf), msgBytes, new Uint8Array(pkBuf));
        } catch (err) {
          cryptoError = err instanceof Error ? err.message : String(err);
        }
      }

      if (
        algoOk &&
        stdOk &&
        isNonEmptyString(slh.keyId) &&
        sigLenOk &&
        pkLenOk &&
        pkFpOk &&
        sigFpOk &&
        digestBound &&
        cryptoSigValid
      ) {
        return {
          status: 'PASS',
          evidence: `FIPS 205 ${slh.algorithm} cryptographically verified via @noble/post-quantum (${SLH_DSA_256S_SIGNATURE_BYTES} B sig, ${SLH_DSA_256S_PUBLIC_KEY_BYTES} B pk, keyId=${slh.keyId}).`,
        };
      }
      const reasons = [];
      if (!algoOk || !stdOk) reasons.push('algorithm/FIPS-205 Category 5 metadata invalid');
      if (!isNonEmptyString(slh.keyId)) reasons.push('missing keyId');
      if (!sigLenOk) reasons.push(`signature length=${sigBuf ? sigBuf.length : 'invalid'} (expected ${SLH_DSA_256S_SIGNATURE_BYTES} B)`);
      if (!pkLenOk) reasons.push(`publicKey length=${pkBuf ? pkBuf.length : 'invalid'} (expected ${SLH_DSA_256S_PUBLIC_KEY_BYTES} B)`);
      if (!pkFpOk) reasons.push('publicKey SHA3-512 fingerprint mismatch');
      if (!sigFpOk) reasons.push('signature SHA3-512 fingerprint mismatch');
      if (!digestBound) reasons.push('signedDigest does not match recomputed dualCombiner');
      if (algoOk && sigLenOk && pkLenOk && digestBound && !cryptoSigValid) {
        reasons.push(cryptoError ? `SLH-DSA-256s verify error (${cryptoError})` : 'SLH-DSA-256s cryptographic signature verification FAILED');
      }
      return {
        status: 'FAIL',
        evidence: `FIPS 205 SLH-DSA-256s verification failed: ${reasons.join('; ')}.`,
      };
    },

    'CV-012': () => {
      const mp = bundle?.signatures?.merkleProof;
      const manifest = bundle?.evidenceManifest;
      if (!mp || typeof mp !== 'object') {
        return { status: 'FAIL', evidence: 'Missing signatures.merkleProof inclusion proof.' };
      }
      if (mp.hashAlgorithm !== 'SHA3-512') {
        return {
          status: 'FAIL',
          evidence: `Unsupported Merkle hashAlgorithm (${String(mp.hashAlgorithm)}); expected SHA3-512.`,
        };
      }
      if (!Number.isInteger(mp.treeSize) || mp.treeSize < 1 || !Number.isInteger(mp.leafIndex) || mp.leafIndex < 0 || mp.leafIndex >= mp.treeSize) {
        return {
          status: 'FAIL',
          evidence: `Invalid Merkle treeSize/leafIndex (treeSize=${String(mp.treeSize)}, leafIndex=${String(mp.leafIndex)}).`,
        };
      }
      const fullImgSha3 = manifest?.fullImageHashSha3_512;
      if (!HEX_128_RE.test(String(fullImgSha3 || ''))) {
        return {
          status: 'FAIL',
          evidence: 'Missing valid evidenceManifest.fullImageHashSha3_512 to bind Merkle leaf.',
        };
      }
      const expectedLeaf = computeMerkleLeafHash(fullImgSha3);
      if (!timingSafeHexEqual(mp.leafHash, expectedLeaf)) {
        return {
          status: 'FAIL',
          evidence: 'Merkle leafHash does not match RFC 6962 SHA3-512(0x00 || evidenceManifest.fullImageHashSha3_512).',
        };
      }
      const inc = verifyMerkleInclusion(mp.leafHash, mp.auditPath, mp.leafIndex, mp.treeSize, mp.rootHash);
      if (!inc.valid) {
        return {
          status: 'FAIL',
          evidence: `RFC 6962 Merkle inclusion proof failed: ${inc.error}`,
        };
      }
      const matchesManifestRoot = timingSafeHexEqual(inc.computedRoot, manifest?.merkleRoot);
      if (matchesManifestRoot) {
        return {
          status: 'PASS',
          evidence: `RFC 6962 (0x00/0x01) SHA3-512 Merkle inclusion proof verified (leafIndex=${mp.leafIndex}/${mp.treeSize}, depth=${mp.auditPath.length}, root=${inc.computedRoot.slice(0, 24)}...).`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `Merkle root mismatch: recomputed=${inc.computedRoot.slice(0, 24)}... vs manifestRoot=${String(manifest?.merkleRoot).slice(0, 24)}....`,
      };
    },

    // -----------------------------------------------------------------------
    // Family 3: CJEU_WARRANT_SCOPE (CV-013..CV-018)
    // -----------------------------------------------------------------------
    'CV-013': () => {
      const auth = bundle?.lawfulAuthority;
      if (!auth || typeof auth !== 'object') {
        return { status: 'FAIL', evidence: 'Missing lawfulAuthority judicial/consent authorization block.' };
      }
      const allowedTypes = new Set([
        'JUDICIAL_WARRANT',
        'INDEPENDENT_ADMINISTRATIVE_ORDER',
        'INFORMED_WRITTEN_CONSENT',
      ]);
      if (!allowedTypes.has(auth.authorizationType)) {
        return {
          status: 'FAIL',
          evidence: `Invalid authorizationType (${String(auth.authorizationType)}).`,
        };
      }
      if (auth.lawfulAcquisitionOnly !== true || auth.zeroExploitAttested !== true) {
        return {
          status: 'FAIL',
          evidence: 'Bundle lacks mandatory lawfulAcquisitionOnly=true and zeroExploitAttested=true attestations.',
        };
      }
      if (!isNonEmptyString(auth.authorizationId) || !isNonEmptyString(auth.issuingAuthority)) {
        return {
          status: 'FAIL',
          evidence: 'Missing authorizationId or issuingAuthority.',
        };
      }
      const issuedMs = parseIsoUtc(auth.issuedAtUtc);
      const fromMs = parseIsoUtc(auth.validFromUtc);
      const untilMs = parseIsoUtc(auth.validUntilUtc);
      const acqMs = parseIsoUtc(auth.acquisitionTimestampUtc);
      if (issuedMs === null || fromMs === null || untilMs === null || acqMs === null) {
        return {
          status: 'FAIL',
          evidence: 'Missing or invalid UTC timestamps in lawfulAuthority.',
        };
      }
      if (acqMs < fromMs || acqMs > untilMs) {
        return {
          status: 'FAIL',
          evidence: `Acquisition (${auth.acquisitionTimestampUtc}) occurred outside authorized window [${auth.validFromUtc}, ${auth.validUntilUtc}].`,
        };
      }
      if (auth.priorReviewCompleted === true) {
        if (issuedMs > acqMs) {
          return {
            status: 'FAIL',
            evidence: `Prior judicial authorization violated: issuedAtUtc (${auth.issuedAtUtc}) is after acquisition (${auth.acquisitionTimestampUtc}).`,
          };
        }
        return {
          status: 'PASS',
          evidence: `Prior ${auth.authorizationType} (${auth.authorizationId}, ${auth.issuingAuthority}) verified active during lawful acquisition.`,
        };
      }
      if (auth.urgentExPostRatification === true) {
        const ratMs = parseIsoUtc(auth.ratifiedAtUtc);
        if (ratMs !== null && ratMs >= acqMs && ratMs - acqMs <= 72 * 3600 * 1000) {
          return {
            status: 'PASS',
            evidence: `Urgent ex-post judicial ratification (${auth.authorizationId}) completed within 72h statutory window.`,
          };
        }
        return {
          status: 'WARN',
          evidence: `Urgent acquisition under ${auth.authorizationId} pending documented ex-post judicial ratification per CJEU C-548/21.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: 'Missing ex-ante prior judicial/independent review per CJEU C-548/21 and 4th Amendment.',
      };
    },

    'CV-014': () => {
      const scope = bundle?.lawfulAuthority?.scopePredicate;
      if (!scope || typeof scope !== 'object') {
        return { status: 'FAIL', evidence: 'Missing lawfulAuthority.scopePredicate.' };
      }
      const startMs = parseIsoUtc(scope.dateRangeStartUtc);
      const endMs = parseIsoUtc(scope.dateRangeEndUtc);
      if (startMs === null || endMs === null || startMs >= endMs) {
        return {
          status: 'FAIL',
          evidence: `Invalid or unbounded scope date range (${String(scope.dateRangeStartUtc)} .. ${String(scope.dateRangeEndUtc)}).`,
        };
      }
      const apps = Array.isArray(scope.allowedApplications) ? scope.allowedApplications : [];
      const cats = Array.isArray(scope.allowedArtifactCategories) ? scope.allowedArtifactCategories : [];
      const combined = [...apps, ...cats].filter((x) => typeof x === 'string');
      const forbiddenWildcard = combined.some((x) =>
        /^(\*|ALL|ALL_UNRESTRICTED|UNBOUNDED|EVERYTHING)$/i.test(x.trim())
      );
      if (combined.length === 0 || forbiddenWildcard || scope.acquisitionScopeEnforced !== true) {
        return {
          status: 'FAIL',
          evidence: `Invalid scope predicate (enumeratedItems=${combined.length}, wildcard=${forbiddenWildcard}, enforced=${String(scope.acquisitionScopeEnforced)}).`,
        };
      }
      return {
        status: 'PASS',
        evidence: `Bounded Art. 4(1)(c) / Particularity scope enforced (${scope.dateRangeStartUtc} to ${scope.dateRangeEndUtc}; ${apps.length} apps, ${cats.length} artifact categories).`,
      };
    },

    'CV-015': () => {
      const pf = bundle?.lawfulAuthority?.privilegeFilter;
      if (!pf || typeof pf !== 'object') {
        return { status: 'FAIL', evidence: 'Missing lawfulAuthority.privilegeFilter configuration.' };
      }
      const cats = Array.isArray(pf.protectedCategories)
        ? pf.protectedCategories.map((c) => String(c).toUpperCase())
        : [];
      const hasAttorney = cats.includes('ATTORNEY_CLIENT');
      const hasMedical = cats.includes('MEDICAL');
      const digestOk = HEX_128_RE.test(String(pf.exclusionRuleSetDigestSha512 || ''));
      const zeroExposed = pf.privilegedItemsExposedToExaminer === 0;
      if (
        pf.enabled === true &&
        hasAttorney &&
        hasMedical &&
        digestOk &&
        pf.taintTeamOrAutomatedQuarantineActive === true &&
        zeroExposed
      ) {
        return {
          status: 'PASS',
          evidence: `Privileged-contact exclusion active (${cats.join(', ')}), zero privileged items exposed to case examiner.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `Privilege exclusion incomplete (enabled=${String(pf.enabled)}, attorney=${hasAttorney}, medical=${hasMedical}, exposed=${String(pf.privilegedItemsExposedToExaminer)}).`,
      };
    },

    'CV-016': () => {
      const esc = bundle?.judicialEscrow;
      if (!esc || typeof esc !== 'object') {
        return { status: 'FAIL', evidence: 'Missing judicialEscrow out-of-scope encryption record.' };
      }
      const algoOk = esc.kemAlgorithm === 'ML-KEM-1024' && esc.aeadAlgorithm === 'AES-256-GCM';
      const quorumOk =
        Number.isInteger(esc.thresholdM) &&
        Number.isInteger(esc.totalSharesN) &&
        esc.thresholdM >= 2 &&
        esc.totalSharesN >= esc.thresholdM;
      const custodians = Array.isArray(esc.escrowCustodians)
        ? esc.escrowCustodians.filter(isNonEmptyString)
        : [];
      const custodiansOk = quorumOk && custodians.length === esc.totalSharesN;
      const digestOk = HEX_128_RE.test(String(esc.sealedCompartmentDigestSha512 || ''));
      if (algoOk && quorumOk && custodiansOk && digestOk) {
        return {
          status: 'PASS',
          evidence: `Out-of-scope escrow sealed with ML-KEM-1024 + AES-256-GCM under ${esc.thresholdM}-of-${esc.totalSharesN} judicial quorum.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `Judicial escrow encryption invalid (kem=${String(esc.kemAlgorithm)}, aead=${String(esc.aeadAlgorithm)}, quorum=${String(esc.thresholdM)}-of-${String(esc.totalSharesN)}, custodians=${custodians.length}).`,
      };
    },

    'CV-017': () => {
      const esc = bundle?.judicialEscrow;
      if (!esc || !Array.isArray(esc.accessAuditLog)) {
        return {
          status: 'FAIL',
          evidence: 'Missing judicialEscrow.accessAuditLog for sealed compartment access verification.',
        };
      }
      const badEvents = esc.accessAuditLog.filter((evt) => {
        if (!evt || typeof evt !== 'object') return true;
        if (evt.authorized === false) return true;
        const sealedComp =
          evt.compartment === 'OUT_OF_SCOPE_SEALED' ||
          evt.compartment === 'PRIVILEGED_QUARANTINE';
        if (sealedComp && !isNonEmptyString(evt.unsealingOrderId)) return true;
        return false;
      });
      if (esc.unauthorizedViewCount !== 0 || badEvents.length > 0) {
        return {
          status: 'FAIL',
          evidence: `Unauthorized examiner view detected on sealed escrow compartment (unauthorizedViewCount=${String(esc.unauthorizedViewCount)}, violatingEvents=${badEvents.length}).`,
        };
      }
      return {
        status: 'PASS',
        evidence: `Zero unauthorized view events across ${esc.accessAuditLog.length} audited escrow log record(s).`,
      };
    },

    'CV-018': () => {
      const m = bundle?.evidenceManifest;
      const sha512Ok = HEX_128_RE.test(String(m?.fullImageHashSha512 || ''));
      const sha3Ok = HEX_128_RE.test(String(m?.fullImageHashSha3_512 || ''));
      const sizeOk = Number.isInteger(m?.fullImageByteLength) && m.fullImageByteLength > 0;
      const parityOk = m?.defenseDiscoveryParityAvailable === true;
      if (sha512Ok && sha3Ok && sizeOk && parityOk) {
        return {
          status: 'PASS',
          evidence: `Full-image bit-exact discovery hashes preserved (${m.fullImageByteLength} bytes, Brady / defense parity enabled).`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `Full-image discovery parity incomplete (sha512=${sha512Ok}, sha3=${sha3Ok}, bytes=${String(m?.fullImageByteLength)}, parity=${String(parityOk)}).`,
      };
    },

    // -----------------------------------------------------------------------
    // Family 4: FRE902_EIDAS2_AFU72 (CV-019..CV-024)
    // -----------------------------------------------------------------------
    'CV-019': () => {
      const fre = bundle?.legalAttestations?.fre902_14;
      if (!fre || typeof fre !== 'object') {
        return { status: 'FAIL', evidence: 'Missing legalAttestations.fre902_14 certificate.' };
      }
      const algos = Array.isArray(fre.hashAlgorithms) ? fre.hashAlgorithms : [];
      const strongAlgo = algos.some((a) => /SHA-?512|SHA3-?512/i.test(String(a)));
      const digestMatch = timingSafeHexEqual(
        fre.certifiedFullImageSha512,
        bundle?.evidenceManifest?.fullImageHashSha512
      );
      const signedOk = parseIsoUtc(fre.signedAtUtc) !== null;
      if (
        fre.certified === true &&
        isNonEmptyString(fre.qualifiedPersonName) &&
        isNonEmptyString(fre.qualifiedPersonCredentials) &&
        isNonEmptyString(fre.processDescription) &&
        strongAlgo &&
        digestMatch &&
        signedOk
      ) {
        return {
          status: 'PASS',
          evidence: `FRE 902(14) self-authentication certificate verified (${fre.qualifiedPersonName}, ${fre.qualifiedPersonCredentials}).`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `FRE 902(14) hash certificate incomplete or digest mismatch (certified=${String(fre.certified)}, digestMatch=${digestMatch}).`,
      };
    },

    'CV-020': () => {
      const eidas = bundle?.legalAttestations?.eidas2;
      if (!eidas || typeof eidas !== 'object') {
        return { status: 'FAIL', evidence: 'Missing legalAttestations.eidas2 ETSI EN 319 422 profile.' };
      }
      const profileOk = /ETSI[\s-]*EN[\s-]*319[\s-]*422/i.test(String(eidas.profile || ''));
      const tsOk = parseIsoUtc(eidas.qualifiedTimestampUtc) !== null;
      const digestOk = ['SHA-384', 'SHA-512', 'SHA3-512'].includes(
        String(eidas.digestAlgorithm || '').toUpperCase()
      );
      if (
        profileOk &&
        isNonEmptyString(eidas.qualifiedTrustServiceProvider) &&
        isNonEmptyString(eidas.qsealSerialNumber) &&
        isNonEmptyString(eidas.tsaPolicyOid) &&
        tsOk &&
        digestOk
      ) {
        return {
          status: 'PASS',
          evidence: `eIDAS 2.0 (${eidas.profile}) QTSP seal/timestamp verified (${eidas.qualifiedTrustServiceProvider}, serial=${eidas.qsealSerialNumber}).`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `eIDAS 2.0 Qualified Electronic Seal/Timestamp profile invalid or incomplete (profile=${String(eidas.profile)}, digestAlgorithm=${String(eidas.digestAlgorithm)}).`,
      };
    },

    'CV-021': () => {
      const cs = bundle?.preservationTelemetry?.clockSkew;
      if (!cs || typeof cs !== 'object') {
        return { status: 'FAIL', evidence: 'Missing preservationTelemetry.clockSkew record.' };
      }
      const skewOk = typeof cs.measuredSkewMs === 'number' && Number.isFinite(cs.measuredSkewMs);
      const srcOk = isNonEmptyString(cs.referenceTimeSource);
      const tsOk = parseIsoUtc(cs.measuredAtUtc) !== null;
      if (!skewOk || !srcOk || !tsOk) {
        return {
          status: 'FAIL',
          evidence: `Invalid clock-skew telemetry (measuredSkewMs=${String(cs.measuredSkewMs)}, source=${String(cs.referenceTimeSource)}).`,
        };
      }
      const absSkew = Math.abs(cs.measuredSkewMs);
      if (absSkew <= 250) {
        return {
          status: 'PASS',
          evidence: `Handset-to-host UTC clock skew ${cs.measuredSkewMs} ms (<= 250 ms bound) against ${cs.referenceTimeSource}.`,
        };
      }
      if (
        isNonEmptyString(cs.skewJustification) &&
        cs.skewJustification.trim().length >= 10 &&
        cs.offsetAppliedInTimeline === true
      ) {
        return {
          status: 'WARN',
          severity: 'MEDIUM',
          evidence: `Handset-to-host UTC clock skew ${cs.measuredSkewMs} ms exceeds 250 ms bound but is documented with timeline offset calibration (${cs.skewJustification}).`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `Undocumented handset-to-host UTC clock skew ${cs.measuredSkewMs} ms exceeds 250 ms threshold without timeline calibration.`,
      };
    },

    'CV-022': () => {
      const far = bundle?.preservationTelemetry?.faradayIsolation;
      if (!far || typeof far !== 'object') {
        return { status: 'FAIL', evidence: 'Missing preservationTelemetry.faradayIsolation telemetry.' };
      }
      const stdOk = /SDIP-27|IEEE-299|EN-50147/i.test(String(far.standard || ''));
      const dbOk = typeof far.attenuationDb === 'number' && far.attenuationDb >= 110;
      if (
        far.shielded === true &&
        stdOk &&
        dbOk &&
        far.rfIntegrityVerified === true &&
        far.cellularWifiBleIsolated === true
      ) {
        return {
          status: 'PASS',
          evidence: `Faraday RF shielding verified (${far.attenuationDb} dB >= 110 dB, ${far.standard}, cellular/Wi-Fi/BLE isolated).`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `Faraday RF shielding failed requirement (shielded=${String(far.shielded)}, attenuationDb=${String(far.attenuationDb)}, standard=${String(far.standard)}).`,
      };
    },

    'CV-023': () => {
      const afu = bundle?.preservationTelemetry?.afu72Window;
      if (!afu || typeof afu !== 'object') {
        return { status: 'FAIL', evidence: 'Missing preservationTelemetry.afu72Window telemetry.' };
      }
      const validStates = new Set(['AFU', 'BFU', 'CONSENT_UNLOCKED']);
      const stateOk = validStates.has(afu.deviceLockStateAtSeizure);
      const elapsedOk =
        typeof afu.elapsedHoursBeforeAcquisition === 'number' &&
        Number.isFinite(afu.elapsedHoursBeforeAcquisition) &&
        afu.elapsedHoursBeforeAcquisition >= 0;
      const lawfulOk =
        afu.lawfulPreservationActionsLogged === true && afu.zeroExploitPreservation === true;
      if (!stateOk || !elapsedOk || !isNonEmptyString(afu.osFamily) || !isNonEmptyString(afu.osVersion) || !lawfulOk) {
        return {
          status: 'FAIL',
          evidence: `Incomplete or non-lawful AFU 72h preservation telemetry (state=${String(afu.deviceLockStateAtSeizure)}, lawfulLogged=${String(afu.lawfulPreservationActionsLogged)}).`,
        };
      }
      if (afu.deviceLockStateAtSeizure === 'AFU') {
        if (afu.inactivityRebootOccurred === true || afu.elapsedHoursBeforeAcquisition >= 72) {
          return {
            status: 'FAIL',
            evidence: `72h AFU inactivity reboot window breached (elapsedHours=${afu.elapsedHoursBeforeAcquisition}, rebootOccurred=${String(afu.inactivityRebootOccurred)}).`,
          };
        }
      } else if (afu.deviceLockStateAtSeizure === 'BFU' && afu.bfuLawfulScopeDocumented !== true) {
        return {
          status: 'FAIL',
          evidence: 'BFU seizure state lacks documented bfuLawfulScopeDocumented attestation.',
        };
      }
      return {
        status: 'PASS',
        evidence: `72h AFU preservation continuity intact (${afu.osFamily} ${afu.osVersion}, state=${afu.deviceLockStateAtSeizure}, elapsed=${afu.elapsedHoursBeforeAcquisition}h, rebootOccurred=${String(afu.inactivityRebootOccurred)}).`,
      };
    },

    'CV-024': () => {
      const chain = bundle?.preservationTelemetry?.iso21043_2Chain;
      if (!Array.isArray(chain) || chain.length < 2) {
        return {
          status: 'FAIL',
          evidence: 'ISO 21043-2 scene-to-lab chain of custody requires at least 2 recorded custody handoffs.',
        };
      }
      let prevMs = -Infinity;
      let prevSeal = null;
      for (let i = 0; i < chain.length; i += 1) {
        const step = chain[i];
        const tsMs = parseIsoUtc(step?.timestampUtc);
        if (
          !step ||
          !isNonEmptyString(step.stage) ||
          !isNonEmptyString(step.custodianId) ||
          !isNonEmptyString(step.tamperEvidentBagSealId) ||
          tsMs === null ||
          step.integrityCheckPassed !== true
        ) {
          return {
            status: 'FAIL',
            evidence: `ISO 21043-2 chain entry [${i}] incomplete or failed integrity check.`,
          };
        }
        if (tsMs < prevMs) {
          return {
            status: 'FAIL',
            evidence: `ISO 21043-2 custody chain timestamp regression at entry [${i}] (${step.stage}).`,
          };
        }
        if (
          prevSeal !== null &&
          step.tamperEvidentBagSealId !== prevSeal &&
          step.previousSealId !== prevSeal
        ) {
          return {
            status: 'FAIL',
            evidence: `Tamper-evident bag seal discontinuity at entry [${i}]: expected ${prevSeal} (or previousSealId=${prevSeal}), got ${step.tamperEvidentBagSealId}.`,
          };
        }
        prevMs = tsMs;
        prevSeal = step.tamperEvidentBagSealId;
      }
      return {
        status: 'PASS',
        evidence: `ISO 21043-2 scene-to-lab custody continuity verified across ${chain.length} monotonic tamper-evident handoffs.`,
      };
    },

    // -----------------------------------------------------------------------
    // Family 5: UKFSR_CFTT_VALIDATION (CV-025..CV-030)
    // -----------------------------------------------------------------------
    'CV-025': () => {
      const s97 = bundle?.validationProvenance?.ukFsrSection97_4;
      if (!s97 || typeof s97 !== 'object') {
        return { status: 'FAIL', evidence: 'Missing validationProvenance.ukFsrSection97_4 record.' };
      }
      const parserMatch =
        isNonEmptyString(s97.validatedParserVersion) &&
        s97.validatedParserVersion === s97.executedParserVersion;
      const osMatch =
        isNonEmptyString(s97.validatedOsBuild) &&
        s97.validatedOsBuild === s97.targetDeviceOsBuild;
      const revalOk = s97.postPatchRevalidationComplete === true;
      const tsOk = parseIsoUtc(s97.validatedAtUtc) !== null;
      if (parserMatch && osMatch && revalOk && tsOk) {
        return {
          status: 'PASS',
          evidence: `UK FSR Code v2 §97.4 exact match verified (parser=${s97.executedParserVersion}, OS build=${s97.targetDeviceOsBuild}).`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `UK FSR Code v2 §97.4 stale/mismatched validation: parser(${String(s97.validatedParserVersion)} vs ${String(s97.executedParserVersion)}), osBuild(${String(s97.validatedOsBuild)} vs ${String(s97.targetDeviceOsBuild)}), postPatchRevalidationComplete=${String(s97.postPatchRevalidationComplete)}.`,
      };
    },

    'CV-026': () => {
      const cftt = bundle?.validationProvenance?.nistCftt;
      if (!cftt || typeof cftt !== 'object') {
        return { status: 'FAIL', evidence: 'Missing validationProvenance.nistCftt record.' };
      }
      const verOk = isSemverAtLeast(cftt.cfttVersion, 3, 3, 0);
      const idOk = isNonEmptyString(cftt.corpusId);
      const digestOk = HEX_128_RE.test(String(cftt.corpusDigestSha512 || ''));
      const rateOk = typeof cftt.passRatePct === 'number' && cftt.passRatePct >= 99.0 && cftt.passRatePct <= 100;
      if (verOk && idOk && digestOk && rateOk) {
        return {
          status: 'PASS',
          evidence: `NIST CFTT v${cftt.cfttVersion} reference corpus (${cftt.corpusId}, passRate=${cftt.passRatePct}%) verified.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `NIST CFTT v3.3 validation incomplete (version=${String(cftt.cfttVersion)}, corpusId=${String(cftt.corpusId)}, digestOk=${digestOk}, passRate=${String(cftt.passRatePct)}).`,
      };
    },

    'CV-027': () => {
      const s31 = bundle?.validationProvenance?.ukFsrSection31_3;
      if (!s31 || typeof s31 !== 'object') {
        return { status: 'FAIL', evidence: 'Missing validationProvenance.ukFsrSection31_3 declaration.' };
      }
      const fieldsOk =
        isNonEmptyString(s31.declarationText) &&
        isNonEmptyString(s31.responsibleIndividual) &&
        parseIsoUtc(s31.signedAtUtc) !== null;
      if (!fieldsOk) {
        return {
          status: 'FAIL',
          evidence: 'UK FSR §31.3 declaration missing declarationText, responsibleIndividual, or signedAtUtc.',
        };
      }
      if (s31.complianceStatus === 'COMPLIANT') {
        return {
          status: 'PASS',
          evidence: `UK FSR §31.3 statutory compliance declaration signed by ${s31.responsibleIndividual} (COMPLIANT).`,
        };
      }
      if (s31.complianceStatus === 'NON_COMPLIANT_MITIGATED' && isNonEmptyString(s31.mitigationPlan)) {
        return {
          status: 'WARN',
          severity: 'MEDIUM',
          evidence: `UK FSR §31.3 declaration states NON_COMPLIANT_MITIGATED with disclosed mitigation plan by ${s31.responsibleIndividual}.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `UK FSR §31.3 invalid complianceStatus (${String(s31.complianceStatus)}).`,
      };
    },

    'CV-028': () => {
      const lab = bundle?.validationProvenance?.iso17025Lab;
      if (!lab || typeof lab !== 'object') {
        return { status: 'FAIL', evidence: 'Missing validationProvenance.iso17025Lab accreditation.' };
      }
      const validUntilMs = parseIsoUtc(lab.validUntilUtc);
      const refMs = parseIsoUtc(bundle?.lawfulAuthority?.acquisitionTimestampUtc) ?? Date.now();
      const unexpired = validUntilMs !== null && validUntilMs >= refMs;
      if (
        isNonEmptyString(lab.accreditationBody) &&
        isNonEmptyString(lab.accreditationNumber) &&
        isNonEmptyString(lab.labName) &&
        lab.scopeIncludesDigitalForensics === true &&
        unexpired
      ) {
        return {
          status: 'PASS',
          evidence: `ISO/IEC 17025 laboratory verified (${lab.labName}, ${lab.accreditationBody} #${lab.accreditationNumber}, valid until ${lab.validUntilUtc}).`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `ISO/IEC 17025 laboratory accreditation missing, out-of-scope, or expired (body=${String(lab.accreditationBody)}, num=${String(lab.accreditationNumber)}, unexpired=${unexpired}).`,
      };
    },

    'CV-029': () => {
      const sp = bundle?.validationProvenance?.schemaPinning;
      if (!sp || typeof sp !== 'object') {
        return { status: 'FAIL', evidence: 'Missing validationProvenance.schemaPinning.' };
      }
      const allowedFamilies = new Set([
        'IOS_SEGB_V1',
        'IOS_SEGB_V2',
        'ANDROID_PROJECT_MAINLINE',
        'ANDROID_PROJECT_MAINLINE_AND_IOS_SEGB_V2',
      ]);
      const allowedPolicies = new Set(['PRESERVE_RAW_AND_FLAG', 'STRICT_REJECT']);
      const digestOk = HEX_128_RE.test(String(sp.schemaDigestSha512 || ''));
      if (
        allowedFamilies.has(sp.osArtifactSchemaFamily) &&
        isNonEmptyString(sp.pinnedSchemaVersion) &&
        digestOk &&
        allowedPolicies.has(sp.unknownFieldsPolicy)
      ) {
        return {
          status: 'PASS',
          evidence: `OS artifact schema pinned (${sp.osArtifactSchemaFamily} @ ${sp.pinnedSchemaVersion}, policy=${sp.unknownFieldsPolicy}).`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `OS artifact schema pinning invalid (family=${String(sp.osArtifactSchemaFamily)}, version=${String(sp.pinnedSchemaVersion)}, policy=${String(sp.unknownFieldsPolicy)}).`,
      };
    },

    'CV-030': () => {
      const rep = bundle?.validationProvenance?.reproducibility;
      if (!rep || typeof rep !== 'object') {
        return { status: 'FAIL', evidence: 'Missing validationProvenance.reproducibility proof.' };
      }
      const buildOk = HEX_128_RE.test(String(rep.deterministicBuildDigestSha512 || ''));
      const runsMatch = timingSafeHexEqual(rep.run1OutputHashSha512, rep.run2OutputHashSha512);
      if (buildOk && runsMatch && rep.bitExactReproducible === true) {
        return {
          status: 'PASS',
          evidence: `Deterministic parser reproducibility verified (dual independent parses match SHA-512 ${rep.run1OutputHashSha512.slice(0, 24)}...).`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `Deterministic parser reproducibility failed (buildOk=${buildOk}, runsMatch=${runsMatch}, bitExactReproducible=${String(rep.bitExactReproducible)}).`,
      };
    },

    // -----------------------------------------------------------------------
    // Family 6: ISO21043_TROJAN_C2PA_AI (CV-031..CV-036)
    // -----------------------------------------------------------------------
    'CV-031': () => {
      const lr = bundle?.evaluativeInterpretation?.iso21043_4;
      if (!lr || typeof lr !== 'object') {
        return {
          status: 'FAIL',
          evidence: 'Missing evaluativeInterpretation.iso21043_4 competing-hypothesis LR block.',
        };
      }
      const hOk = isNonEmptyString(lr.prosecutionHypothesis) && isNonEmptyString(lr.alternativeHypothesis);
      const pUser = lr.pEvidenceGivenHUser;
      const pImplant = lr.pEvidenceGivenHImplant;
      const probsOk =
        typeof pUser === 'number' &&
        Number.isFinite(pUser) &&
        pUser > 0 &&
        pUser <= 1 &&
        typeof pImplant === 'number' &&
        Number.isFinite(pImplant) &&
        pImplant > 0 &&
        pImplant <= 1;
      const expectedLr = probsOk ? pUser / pImplant : NaN;
      const lrMatch =
        probsOk &&
        typeof lr.likelihoodRatio === 'number' &&
        Number.isFinite(lr.likelihoodRatio) &&
        lr.likelihoodRatio > 0 &&
        Math.abs(lr.likelihoodRatio - expectedLr) / expectedLr <= 0.01;
      if (hOk && lrMatch && isNonEmptyString(lr.verbalScale)) {
        return {
          status: 'PASS',
          evidence: `ISO 21043-4 Bayesian LR=${lr.likelihoodRatio} (P(E|H_user)=${pUser}, P(E|H_implant)=${pImplant}, scale="${lr.verbalScale}") verified.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `ISO 21043-4 competing-hypothesis LR invalid or inconsistent (LR=${String(lr.likelihoodRatio)}, expected=${Number.isFinite(expectedLr) ? expectedLr.toFixed(4) : 'NaN'}).`,
      };
    },

    'CV-032': () => {
      const s360 = bundle?.evaluativeInterpretation?.sentinel360Telemetry;
      if (!s360 || typeof s360 !== 'object') {
        return {
          status: 'FAIL',
          evidence: 'Missing evaluativeInterpretation.sentinel360Telemetry integrity block.',
        };
      }
      const engineOk = /SENTINEL-360/i.test(String(s360.engine || ''));
      const digestOk = HEX_128_RE.test(String(s360.telemetryDigestSha512 || ''));
      const countOk = Number.isInteger(s360.spywareIndicatorsFound) && s360.spywareIndicatorsFound >= 0;
      if (
        !engineOk ||
        s360.mvtIocScanCompleted !== true ||
        !isNonEmptyString(s360.iocCorpusVersion) ||
        s360.hardwareAttestationChecked !== true ||
        !isNonEmptyString(s360.hardwareAttestationSource) ||
        !countOk ||
        !digestOk
      ) {
        return {
          status: 'FAIL',
          evidence: `SENTINEL-360 MVT / StrongBox / Shutdown.log telemetry incomplete (engine=${String(s360.engine)}, mvtDone=${String(s360.mvtIocScanCompleted)}, hwAttest=${String(s360.hardwareAttestationChecked)}).`,
        };
      }
      if (s360.spywareIndicatorsFound > 0 && s360.trojanDefenseReconciled !== true) {
        return {
          status: 'FAIL',
          evidence: `SENTINEL-360 detected ${s360.spywareIndicatorsFound} spyware indicator(s) without H_implant Trojan-defense reconciliation.`,
        };
      }
      return {
        status: 'PASS',
        evidence: `SENTINEL-360 MVT + ${s360.hardwareAttestationSource} telemetry verified (${s360.spywareIndicatorsFound} spyware IoCs, corpus ${s360.iocCorpusVersion}).`,
      };
    },

    'CV-033': () => {
      const lim = bundle?.evaluativeInterpretation?.iso21043_5Limitations;
      if (!lim || typeof lim !== 'object') {
        return {
          status: 'FAIL',
          evidence: 'Missing mandatory evaluativeInterpretation.iso21043_5Limitations block.',
        };
      }
      const stmt = String(lim.statement || '');
      const epistemicOk =
        /absence/i.test(stmt) &&
        /(non-occurrence|not prove|does not prove|does not establish)/i.test(stmt);
      const listOk = Array.isArray(lim.scopeLimitations) && lim.scopeLimitations.filter(isNonEmptyString).length >= 1;
      if (lim.present === true && epistemicOk && listOk) {
        return {
          status: 'PASS',
          evidence: `ISO 21043-5 mandatory limitation statement present with ${lim.scopeLimitations.length} explicit technical scope limitation(s).`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `ISO 21043-5 mandatory limitation statement missing or fails to state that absence of an artifact does not prove non-occurrence.`,
      };
    },

    'CV-034': () => {
      const ver = bundle?.evaluativeInterpretation?.veritasMediaAuthenticity;
      if (!ver || typeof ver !== 'object') {
        return {
          status: 'FAIL',
          evidence: 'Missing evaluativeInterpretation.veritasMediaAuthenticity C2PA 2.1 / PRNU / spectral verdict.',
        };
      }
      const engineOk = /VERITAS/i.test(String(ver.engine || ''));
      const c2paOk = isSemverAtLeast(ver.c2paSpecVersion, 2, 1, 0);
      const digestOk = HEX_128_RE.test(String(ver.manifestDigestSha512 || ''));
      const prnuOk = ['VERIFIED_MATCH', 'NOT_APPLICABLE_NON_VISUAL'].includes(ver.prnuSensorCheckStatus);
      const audioOk = ['VERIFIED_AUTHENTIC', 'NOT_APPLICABLE_NON_AUDIO'].includes(
        ver.audioSpectralCheckStatus
      );
      const verdictOk = ['AUTHENTIC_VERIFIED', 'NO_MEDIA_IN_SCOPE'].includes(ver.overallVerdict);
      if (engineOk && c2paOk && digestOk && prnuOk && audioOk && verdictOk) {
        return {
          status: 'PASS',
          evidence: `VERITAS C2PA ${ver.c2paSpecVersion} + PRNU (${ver.prnuSensorCheckStatus}) + audio spectral (${ver.audioSpectralCheckStatus}) verified: ${ver.overallVerdict}.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `VERITAS media authenticity check failed/flagged synthetic or unverified (verdict=${String(ver.overallVerdict)}, prnu=${String(ver.prnuSensorCheckStatus)}, audio=${String(ver.audioSpectralCheckStatus)}, c2pa=${String(ver.c2paSpecVersion)}).`,
      };
    },

    'CV-035': () => {
      const ai = bundle?.evaluativeInterpretation?.aiGovernance;
      if (!ai || typeof ai !== 'object' || typeof ai.aiAssistedAnalysisUsed !== 'boolean') {
        return {
          status: 'FAIL',
          evidence: 'Missing evaluativeInterpretation.aiGovernance EU AI Act Annex III disclosure.',
        };
      }
      if (ai.aiAssistedAnalysisUsed === false) {
        if (ai.manualVerificationAttested === true) {
          return {
            status: 'PASS',
            evidence: 'No AI-assisted analysis used; manual deterministic forensic verification attested.',
          };
        }
        return {
          status: 'FAIL',
          evidence: 'aiAssistedAnalysisUsed=false without manualVerificationAttested=true.',
        };
      }
      if (
        ai.euAiActAnnexIIICompliant !== true ||
        ai.dutchJudicialAiCompliant !== true ||
        !isNonEmptyString(ai.humanOversightReviewer) ||
        !isNonEmptyString(ai.modelIdentifier) ||
        !isNonEmptyString(ai.modelVersion) ||
        !Array.isArray(ai.aiGeneratedLeads)
      ) {
        return {
          status: 'FAIL',
          evidence: 'EU AI Act Annex III / Dutch Judicial AI oversight metadata incomplete for AI-assisted analysis.',
        };
      }
      for (let i = 0; i < ai.aiGeneratedLeads.length; i += 1) {
        const lead = ai.aiGeneratedLeads[i];
        const cites = Array.isArray(lead?.inlineSourceCitations) ? lead.inlineSourceCitations : [];
        if (lead?.humanVerified !== true || cites.length === 0) {
          return {
            status: 'FAIL',
            evidence: `AI lead [${i}] (${String(lead?.leadId)}) lacks human verification or inline source citations.`,
          };
        }
        for (const cite of cites) {
          if (!isNonEmptyString(cite?.nodeId) || !nodeMap.has(cite.nodeId) || !isNonEmptyString(cite?.locator)) {
            return {
              status: 'FAIL',
              evidence: `AI lead [${i}] contains unresolved or incomplete inline source citation (${String(cite?.nodeId)} @ ${String(cite?.locator)}).`,
            };
          }
        }
      }
      return {
        status: 'PASS',
        evidence: `EU AI Act Annex III & Dutch Judicial AI oversight verified (${ai.aiGeneratedLeads.length} AI lead(s), 100% inline-cited and human-verified by ${ai.humanOversightReviewer}).`,
      };
    },

    'CV-036': () => {
      const sep = bundle?.evaluativeInterpretation?.leadProofSeparation;
      if (!sep || typeof sep !== 'object') {
        return {
          status: 'FAIL',
          evidence: 'Missing evaluativeInterpretation.leadProofSeparation attestation.',
        };
      }
      if (
        sep.strictSeparationEnforced !== true ||
        sep.investigativeLeadsExcludedFromEvidentiaryWeight !== true
      ) {
        return {
          status: 'FAIL',
          evidence: 'Strict separation between investigative leads and evaluative court proof is not enforced.',
        };
      }
      const leads = Array.isArray(bundle?.evaluativeInterpretation?.aiGovernance?.aiGeneratedLeads)
        ? bundle.evaluativeInterpretation.aiGovernance.aiGeneratedLeads
        : [];
      for (const lead of leads) {
        if (lead?.evidentiaryRole !== 'INVESTIGATIVE_LEAD_ONLY') {
          return {
            status: 'FAIL',
            evidence: `AI-assisted lead ${String(lead?.leadId)} illegally assigned evidentiaryRole=${String(lead?.evidentiaryRole)} (must be INVESTIGATIVE_LEAD_ONLY).`,
          };
        }
      }
      const exhibits = Array.isArray(sep.courtExhibits) ? sep.courtExhibits : [];
      if (exhibits.length === 0) {
        return {
          status: 'FAIL',
          evidence: 'No deterministic courtExhibits listed in leadProofSeparation.',
        };
      }
      for (const ex of exhibits) {
        if (
          ex?.verificationBasis !== 'DETERMINISTIC_FORENSIC_ARTIFACT' ||
          ex?.aiLeadPromotedDirectly !== false ||
          !isNonEmptyString(ex?.nodeId) ||
          !nodeMap.has(ex.nodeId)
        ) {
          return {
            status: 'FAIL',
            evidence: `Court exhibit ${String(ex?.exhibitId)} fails deterministic separation boundary (basis=${String(ex?.verificationBasis)}, aiLeadPromotedDirectly=${String(ex?.aiLeadPromotedDirectly)}).`,
          };
        }
      }
      return {
        status: 'PASS',
        evidence: `Strict investigative-lead vs evaluative-proof separation verified (${exhibits.length} deterministic court exhibit(s), ${leads.length} isolated lead(s)).`,
      };
    },
  };
}

// ===========================================================================
// Public Verification API
// ===========================================================================

/**
 * Run all 36 deterministic courtroom evidence verification rules (CV-001..CV-036)
 * against a UCO/CASE 1.3+ forensic bundle.
 *
 * @param {object} bundle
 * @param {{ strict?: boolean, checkedAtIso?: string }} [options]
 */
export function verifyCaseBundle(bundle, options = {}) {
  const strict = Boolean(options?.strict);
  const checkedAtIso = options?.checkedAtIso || new Date().toISOString();

  const isObj = Boolean(bundle && typeof bundle === 'object' && !Array.isArray(bundle));
  let computedDigests = null;
  if (isObj) {
    try {
      computedDigests = computeDualDigest(bundle);
    } catch {
      computedDigests = null;
    }
  }

  const graph = isObj && Array.isArray(bundle['@graph']) ? bundle['@graph'] : [];
  const nodeMap = new Map();
  for (const node of graph) {
    if (node && typeof node === 'object' && isNonEmptyString(node['@id'])) {
      nodeMap.set(node['@id'], node);
    }
  }

  const evaluators = buildRuleEvaluators(isObj ? bundle : {}, {
    computedDigests,
    nodeMap,
  });

  const findings = [];
  let passedCount = 0;
  let failedCount = 0;
  let warningCount = 0;

  for (const rule of CASE_VERIFY_RULES) {
    const fn = evaluators[rule.id];
    let outcome;
    try {
      outcome = fn();
    } catch (err) {
      outcome = {
        status: 'FAIL',
        evidence: `Rule evaluation error: ${err.message}`,
      };
    }

    const status = outcome.status === 'PASS' || outcome.status === 'WARN' ? outcome.status : 'FAIL';
    if (status === 'PASS') passedCount += 1;
    else if (status === 'WARN') warningCount += 1;
    else failedCount += 1;

    findings.push({
      ruleId: rule.id,
      family: rule.family,
      title: rule.title,
      statutoryBasis: rule.statutoryBasis,
      severity: outcome.severity || rule.severity,
      status,
      passed: status === 'PASS',
      evidence: outcome.evidence,
      remediation: status === 'PASS' ? null : outcome.remediation || rule.remediation,
    });
  }

  const totalRules = CASE_VERIFY_RULES.length;
  const scorePct = Number((((passedCount + warningCount * 0.5) / totalRules) * 100).toFixed(2));

  let verdict;
  if (failedCount > 0) {
    verdict = 'REJECTED_TAMPERED_OR_NONCOMPLIANT';
  } else if (warningCount > 0) {
    verdict = 'ADVISORY_WARNINGS';
  } else {
    verdict = 'ADMISSIBLE_VERIFIED';
  }

  const ok = failedCount === 0 && (!strict || warningCount === 0);

  return {
    ok,
    verdict,
    scorePct,
    passedCount,
    failedCount,
    warningCount,
    totalRules,
    computedDigests,
    findings,
    checkedAtIso,
    verifierVersion: PACKAGE_VERSION,
  };
}

// ===========================================================================
// Sample Bundle Builders (Valid EU, Valid US, and Tampered Fixture)
// ===========================================================================

/**
 * Seal an unsigned sample bundle with real SHA-512, SHA3-512, Dual-Hash Combiner,
 * SHA3-512 Merkle inclusion proof, and structurally valid FIPS 204 ML-DSA-87 (4,627 B)
 * + FIPS 205 SLH-DSA-256s (29,792 B) signatures bound to the recomputed dualCombiner.
 *
 * @param {object} unsignedBundle
 * @param {string} keyPrefix
 * @returns {object}
 */
const RUNTIME_SAMPLE_SEAL_CACHE = new Map();

/**
 * Cryptographically seal an unsigned UCO/CASE 1.3+ bundle with real FIPS 204 ML-DSA-87
 * and FIPS 205 SLH-DSA-SHAKE-256s signatures via @noble/post-quantum plus RFC 6962 Merkle proof.
 *
 * @param {object} unsignedBundle
 * @param {{ keyPrefix?: string, mlDsaKeyPair?: { publicKey: Uint8Array, secretKey: Uint8Array }, slhDsaKeyPair?: { publicKey: Uint8Array, secretKey: Uint8Array }, merkleLeaves?: string[] }} [options]
 * @returns {object}
 */
export function sealCaseBundleWithDualPqc(unsignedBundle, options = {}) {
  const keyPrefix = options.keyPrefix || 'syzygy-dfir';
  const clone = structuredClone(stripSignatureEnvelope(unsignedBundle));
  const fullImgSha3 = clone.evidenceManifest.fullImageHashSha3_512;
  const leaves =
    Array.isArray(options.merkleLeaves) && options.merkleLeaves.length >= 1
      ? options.merkleLeaves
      : [
          computeMerkleLeafHash(fullImgSha3),
          computeMerkleLeafHash(crypto.createHash('sha3-512').update(`${keyPrefix}:manifest-chunk-1`, 'utf8').digest('hex')),
          computeMerkleLeafHash(crypto.createHash('sha3-512').update(`${keyPrefix}:manifest-chunk-2`, 'utf8').digest('hex')),
          computeMerkleLeafHash(crypto.createHash('sha3-512').update(`${keyPrefix}:manifest-chunk-3`, 'utf8').digest('hex')),
        ];
  const merkle = buildMerkleProof(leaves, 0);
  clone.evidenceManifest.merkleRoot = merkle.rootHash;

  const digests = computeDualDigest(clone);
  const msgBytes = buildPqcSigningMessage(digests.dualCombiner);
  const kp =
    options.mlDsaKeyPair && options.slhDsaKeyPair
      ? { mlDsa87: options.mlDsaKeyPair, slhDsa256s: options.slhDsaKeyPair }
      : generateDualPqcKeyPair(keyPrefix);

  const mlPk = Buffer.from(kp.mlDsa87.publicKey);
  const mlSig = Buffer.from(ml_dsa87.sign(msgBytes, kp.mlDsa87.secretKey));
  const slhPk = Buffer.from(kp.slhDsa256s.publicKey);
  const slhSig = Buffer.from(slh_dsa_shake_256s.sign(msgBytes, kp.slhDsa256s.secretKey));

  return {
    ...clone,
    signatures: {
      digests: {
        sha512: digests.sha512,
        sha3_512: digests.sha3_512,
        domainSeparator: digests.domainSeparator,
        dualCombiner: digests.dualCombiner,
      },
      mlDsa87: {
        algorithm: 'ML-DSA-87',
        nistStandard: 'FIPS 204',
        securityCategory: 5,
        keyId: `${keyPrefix}-mldsa87-2026-01`,
        publicKeyBase64: mlPk.toString('base64'),
        publicKeyFingerprintSha3_512: crypto.createHash('sha3-512').update(mlPk).digest('hex'),
        signedDigest: digests.dualCombiner,
        signatureBase64: mlSig.toString('base64'),
        signatureSha3_512: crypto.createHash('sha3-512').update(mlSig).digest('hex'),
      },
      slhDsa256s: {
        algorithm: 'SLH-DSA-SHAKE-256s',
        nistStandard: 'FIPS 205',
        securityCategory: 5,
        keyId: `${keyPrefix}-slhdsa256s-2026-01`,
        publicKeyBase64: slhPk.toString('base64'),
        publicKeyFingerprintSha3_512: crypto.createHash('sha3-512').update(slhPk).digest('hex'),
        signedDigest: digests.dualCombiner,
        signatureBase64: slhSig.toString('base64'),
        signatureSha3_512: crypto.createHash('sha3-512').update(slhSig).digest('hex'),
      },
      merkleProof: {
        hashAlgorithm: 'SHA3-512',
        rootHash: merkle.rootHash,
        leafHash: merkle.leafHash,
        leafIndex: merkle.leafIndex,
        treeSize: merkle.treeSize,
        auditPath: merkle.auditPath,
      },
    },
  };
}

function sealSampleBundle(unsignedBundle, keyPrefix) {
  const fullImgSha3 = unsignedBundle.evidenceManifest.fullImageHashSha3_512;
  const leaf0 = computeMerkleLeafHash(fullImgSha3);
  const leaf1 = computeMerkleLeafHash(
    crypto.createHash('sha3-512').update(`${keyPrefix}:manifest-chunk-1`, 'utf8').digest('hex')
  );
  const leaf2 = computeMerkleLeafHash(
    crypto.createHash('sha3-512').update(`${keyPrefix}:manifest-chunk-2`, 'utf8').digest('hex')
  );
  const leaf3 = computeMerkleLeafHash(
    crypto.createHash('sha3-512').update(`${keyPrefix}:manifest-chunk-3`, 'utf8').digest('hex')
  );
  const merkle = buildMerkleProof([leaf0, leaf1, leaf2, leaf3], 0);
  unsignedBundle.evidenceManifest.merkleRoot = merkle.rootHash;

  const digests = computeDualDigest(unsignedBundle);
  const cacheKey = `${keyPrefix}:${digests.dualCombiner}`;
  const precomputed = PRECOMPUTED_SAMPLE_PQC_SEALS[cacheKey] || RUNTIME_SAMPLE_SEAL_CACHE.get(cacheKey);
  if (precomputed) {
    return {
      ...unsignedBundle,
      signatures: {
        digests: {
          sha512: digests.sha512,
          sha3_512: digests.sha3_512,
          domainSeparator: digests.domainSeparator,
          dualCombiner: digests.dualCombiner,
        },
        mlDsa87: structuredClone(precomputed.mlDsa87),
        slhDsa256s: structuredClone(precomputed.slhDsa256s),
        merkleProof: {
          hashAlgorithm: 'SHA3-512',
          rootHash: merkle.rootHash,
          leafHash: merkle.leafHash,
          leafIndex: merkle.leafIndex,
          treeSize: merkle.treeSize,
          auditPath: merkle.auditPath,
        },
      },
    };
  }

  const freshlySigned = sealCaseBundleWithDualPqc(unsignedBundle, { keyPrefix, merkleLeaves: [leaf0, leaf1, leaf2, leaf3] });
  RUNTIME_SAMPLE_SEAL_CACHE.set(cacheKey, {
    mlDsa87: structuredClone(freshlySigned.signatures.mlDsa87),
    slhDsa256s: structuredClone(freshlySigned.signatures.slhDsa256s),
  });
  return freshlySigned;
}

/**
 * Create a complete, self-consistent, strictly lawful UCO/CASE 1.3+ forensic evidence bundle
 * passing 36/36 courtroom verification rules for either EU or US jurisdiction.
 *
 * @param {'EU' | 'US'} [jurisdiction='EU']
 * @returns {object}
 */
export function createSampleValidBundle(jurisdiction = 'EU') {
  const jur = String(jurisdiction || 'EU').toUpperCase();
  if (jur !== 'EU' && jur !== 'US') {
    throw new Error(`Unsupported jurisdiction "${jurisdiction}". Expected "EU" or "US".`);
  }

  const isEU = jur === 'EU';
  const entityName = isEU
    ? 'Syzygy Holdings B.V. (Standalone EU Entity)'
    : 'Syzygy Defense, Inc. (Standalone US Entity)';
  const keyPrefix = isEU ? 'syzygy-eu-dfir' : 'syzygy-us-dfir';

  const fullImageSeed = `${keyPrefix}:lawful-consent-warrant-backup-2026-001`;
  const fullImageHashSha512 = crypto.createHash('sha512').update(fullImageSeed, 'utf8').digest('hex');
  const fullImageHashSha3_512 = crypto.createHash('sha3-512').update(fullImageSeed, 'utf8').digest('hex');

  const ids = isEU
    ? {
        examiner: 'kb:person-11111111-2222-4333-8444-555555555501',
        tool: 'kb:tool-11111111-2222-4333-8444-555555555502',
        device: 'kb:device-11111111-2222-4333-8444-555555555503',
        artifact: 'kb:file-11111111-2222-4333-8444-555555555504',
        provenance: 'kb:provenance-11111111-2222-4333-8444-555555555505',
        actionSeize: 'kb:action-11111111-2222-4333-8444-555555555506',
        actionAcquire: 'kb:action-11111111-2222-4333-8444-555555555507',
        actionSeal: 'kb:action-11111111-2222-4333-8444-555555555508',
      }
    : {
        examiner: 'kb:person-aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeee01',
        tool: 'kb:tool-aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeee02',
        device: 'kb:device-aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeee03',
        artifact: 'kb:file-aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeee04',
        provenance: 'kb:provenance-aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeee05',
        actionSeize: 'kb:action-aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeee06',
        actionAcquire: 'kb:action-aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeee07',
        actionSeal: 'kb:action-aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeee08',
      };

  const unsignedBundle = {
    '@context': {
      kb: 'http://example.org/kb/',
      'case-investigation': 'https://ontology.caseontology.org/case/investigation/',
      'uco-core': 'https://ontology.unifiedcyberontology.org/uco/core/',
      'uco-identity': 'https://ontology.unifiedcyberontology.org/uco/identity/',
      'uco-observable': 'https://ontology.unifiedcyberontology.org/uco/observable/',
      'uco-tool': 'https://ontology.unifiedcyberontology.org/uco/tool/',
    },
    caseVersion: '1.3.0',
    ucoVersion: '1.3.0',
    bundleId: isEU ? 'SYZ-CASE-EU-2026-00419' : 'SYZ-CASE-US-2026-00872',
    jurisdiction: jur,
    publishingEntity: entityName,
    serialization: {
      canonicalProfile: 'RFC8785-JCS',
      utf8Normalized: true,
    },
    '@graph': [
      {
        '@id': ids.examiner,
        '@type': 'uco-identity:Person',
        name: isEU ? 'Dr. Hendrik van der Berg' : 'Morgan E. Vance, CCE, GCFA',
        badgeOrAccreditationId: isEU ? 'NL-RvA-DFIR-4421' : 'US-ANAB-DFIR-8814',
        organization: isEU
          ? 'Netherlands Sovereign Digital Forensics Laboratory (ISO/IEC 17025)'
          : 'Federal Digital Evidence Examination Unit (ISO/IEC 17025)',
      },
      {
        '@id': ids.tool,
        '@type': 'uco-tool:Tool',
        vendor: entityName,
        name: 'Syzygy Lawful DFIR Collector & Parser Suite',
        version: '4.2.1-lawful-cftt33',
        lawfulScopeOnly: true,
      },
      {
        '@id': ids.device,
        '@type': 'uco-observable:MobileDevice',
        manufacturer: isEU ? 'Apple' : 'Google',
        model: isEU ? 'iPhone 17 Pro' : 'Pixel 10 Pro',
        osFamily: isEU ? 'iOS' : 'Android',
        osVersion: isEU ? '26.1' : '16.0',
        osBuild: isEU ? '23B85' : 'BP2A.260305.019',
        acquisitionMethod: 'LAWFUL_WARRANT_AUTHORIZED_CONSENT_LOGICAL_AND_ENCRYPTED_BACKUP',
      },
      {
        '@id': ids.artifact,
        '@type': 'uco-observable:File',
        fileName: isEU ? 'exhibit_01_scoped_messages_and_media.tar' : 'exhibit_01_scoped_communications.tar',
        mimeType: 'application/x-tar',
        sizeInBytes: 18432000,
        sha512: crypto.createHash('sha512').update(`${keyPrefix}:exhibit-01`, 'utf8').digest('hex'),
        sha3_512: crypto.createHash('sha3-512').update(`${keyPrefix}:exhibit-01`, 'utf8').digest('hex'),
      },
      {
        '@id': ids.provenance,
        '@type': 'case-investigation:ProvenanceRecord',
        exhibitNumber: isEU ? 'EXH-NL-2026-01' : 'EXH-SDNY-2026-01',
        description:
          'Lawful warrant-authorized logical acquisition and cryptographic sealing with zero exploit tooling.',
        object: [ids.device, ids.artifact],
      },
      {
        '@id': ids.actionSeize,
        '@type': 'case-investigation:InvestigativeAction',
        sequenceOrder: 1,
        name: 'Lawful Warrant Seizure & SDIP-27 Faraday Isolation',
        startTime: '2026-11-14T08:15:00Z',
        endTime: '2026-11-14T08:30:00Z',
        performer: ids.examiner,
        instrument: ids.tool,
        object: [ids.device],
        provenanceRecord: ids.provenance,
      },
      {
        '@id': ids.actionAcquire,
        '@type': 'case-investigation:InvestigativeAction',
        sequenceOrder: 2,
        previousAction: ids.actionSeize,
        name: 'Lawful Warrant-Scoped Acquisition & Privilege Filtering',
        startTime: '2026-11-14T10:00:00Z',
        endTime: '2026-11-14T11:20:00Z',
        performer: ids.examiner,
        instrument: ids.tool,
        object: [ids.device],
        result: [ids.artifact],
        provenanceRecord: ids.provenance,
      },
      {
        '@id': ids.actionSeal,
        '@type': 'case-investigation:InvestigativeAction',
        sequenceOrder: 3,
        previousAction: ids.actionAcquire,
        name: 'Dual-PQC Courtroom Evidence Sealing (ML-DSA-87 + SLH-DSA-256s)',
        startTime: '2026-11-14T11:25:00Z',
        endTime: '2026-11-14T11:30:00Z',
        performer: ids.examiner,
        instrument: ids.tool,
        object: [ids.artifact],
        provenanceRecord: ids.provenance,
      },
    ],
    evidenceManifest: {
      fullImageHashSha512,
      fullImageHashSha3_512,
      fullImageByteLength: 68719476736,
      merkleRoot: '',
      defenseDiscoveryParityAvailable: true,
    },
    lawfulAuthority: {
      authorizationType: 'JUDICIAL_WARRANT',
      authorizationId: isEU ? 'RB-AMS-RC-2026-88412' : '26-MAG-04192-SDNY',
      issuingAuthority: isEU
        ? 'Rechtbank Amsterdam — Rechter-Commissaris (Prior Judicial Review)'
        : 'U.S. District Court, Southern District of New York — U.S. Magistrate Judge',
      issuedAtUtc: '2026-11-13T16:00:00Z',
      validFromUtc: '2026-11-14T00:00:00Z',
      validUntilUtc: '2026-11-28T23:59:59Z',
      acquisitionTimestampUtc: '2026-11-14T10:00:00Z',
      priorReviewCompleted: true,
      lawfulAcquisitionOnly: true,
      zeroExploitAttested: true,
      scopePredicate: {
        legalBasis: isEU
          ? 'CJEU Grand Chamber C-548/21 & EU Directive 2016/680 Art. 4(1)(c)'
          : 'US Constitution 4th Amendment Particularity (Riley v. California) & Cross-Border MLA Parity',
        dateRangeStartUtc: '2026-09-01T00:00:00Z',
        dateRangeEndUtc: '2026-11-14T08:15:00Z',
        allowedApplications: ['com.apple.MobileSMS', 'org.whispersystems.signal'],
        allowedArtifactCategories: ['DIRECT_MESSAGES', 'CALL_METADATA', 'VERIFIED_MEDIA_ATTACHMENTS'],
        acquisitionScopeEnforced: true,
      },
      privilegeFilter: {
        enabled: true,
        protectedCategories: ['ATTORNEY_CLIENT', 'MEDICAL', 'JOURNALISTIC_SOURCE'],
        exclusionRuleSetDigestSha512: crypto
          .createHash('sha512')
          .update(`${keyPrefix}:privilege-ruleset-v2`, 'utf8')
          .digest('hex'),
        taintTeamOrAutomatedQuarantineActive: true,
        privilegedItemsExposedToExaminer: 0,
      },
    },
    judicialEscrow: {
      kemAlgorithm: 'ML-KEM-1024',
      aeadAlgorithm: 'AES-256-GCM',
      thresholdM: 2,
      totalSharesN: 3,
      escrowCustodians: [
        isEU ? 'Rechter-Commissaris Escrow Key #1' : 'U.S. Magistrate Court Clerk Key #1',
        isEU ? 'Independent Defense Counsel Key #2' : 'Defense Counsel Escrow Key #2',
        isEU ? 'Public Prosecutor Oversight Key #3' : 'AUSA Filter-Team Key #3',
      ],
      sealedCompartmentDigestSha512: crypto
        .createHash('sha512')
        .update(`${keyPrefix}:escrow-compartment-01`, 'utf8')
        .digest('hex'),
      unauthorizedViewCount: 0,
      accessAuditLog: [
        {
          eventId: 'ESC-LOG-001',
          timestampUtc: '2026-11-14T11:18:00Z',
          actorId: ids.examiner,
          compartment: 'IN_SCOPE_WARRANT_AUTHORIZED',
          action: 'READ_SCOPED_ARTIFACT',
          authorized: true,
        },
        {
          eventId: 'ESC-LOG-002',
          timestampUtc: '2026-11-14T11:24:00Z',
          actorId: 'system:ml-kem-1024-escrow-sealer',
          compartment: 'OUT_OF_SCOPE_SEALED',
          action: 'SEAL_WRITE_ONLY',
          authorized: true,
          unsealingOrderId: 'SEAL-AT-ACQUISITION-WRITE-ONLY',
        },
      ],
    },
    legalAttestations: {
      fre902_14: {
        certified: true,
        qualifiedPersonName: isEU ? 'Dr. Hendrik van der Berg' : 'Morgan E. Vance, CCE, GCFA',
        qualifiedPersonCredentials: isEU
          ? 'Senior Forensic Scientist (RvA ISO/IEC 17025 L146; EU-US MLA FRE 902(14) Parity)'
          : 'Certified Computer Examiner (CCE), ANAB ISO/IEC 17025 Lead Examiner',
        processDescription:
          'Lawful warrant-authorized acquisition verified via deterministic dual SHA-512 / SHA3-512 cryptographic digests and bit-exact dual-run parser verification.',
        hashAlgorithms: ['SHA-512', 'SHA3-512'],
        certifiedFullImageSha512: fullImageHashSha512,
        signedAtUtc: '2026-11-14T11:30:00Z',
      },
      eidas2: {
        profile: 'ETSI EN 319 422',
        qualifiedTrustServiceProvider: isEU
          ? 'QuoVadis Trustlink B.V. (EU Trust List QTSP-NL-04)'
          : 'DigiCert Europe / Qualified Cross-Border QTSP Timestamp Bridge (ETSI EN 319 422)',
        qsealSerialNumber: isEU ? 'QSEAL-NL-2026-99A4F102' : 'QSEAL-XB-2026-77C8E219',
        tsaPolicyOid: '0.4.0.2023.1.1',
        qualifiedTimestampUtc: '2026-11-14T11:30:05Z',
        digestAlgorithm: 'SHA-512',
      },
    },
    preservationTelemetry: {
      clockSkew: {
        measuredSkewMs: 14,
        referenceTimeSource: 'NTS-Stratum-1-UTC-GPSDO',
        measuredAtUtc: '2026-11-14T09:55:00Z',
        offsetAppliedInTimeline: true,
      },
      faradayIsolation: {
        shielded: true,
        standard: 'NATO SDIP-27 Level A / IEEE-299',
        attenuationDb: 118.4,
        rfIntegrityVerified: true,
        cellularWifiBleIsolated: true,
      },
      afu72Window: {
        deviceLockStateAtSeizure: 'AFU',
        osFamily: isEU ? 'iOS' : 'Android',
        osVersion: isEU ? '26.1' : '16.0 (Google Play Services 25.18)',
        elapsedHoursBeforeAcquisition: 1.75,
        inactivityRebootOccurred: false,
        lawfulPreservationActionsLogged: true,
        zeroExploitPreservation: true,
      },
      iso21043_2Chain: [
        {
          stage: 'SCENE_SEIZURE_FARADAY_PACKAGING',
          custodianId: isEU ? 'OFFICER-NL-9012' : 'AGENT-US-4410',
          tamperEvidentBagSealId: 'SEAL-TE-2026-009184',
          timestampUtc: '2026-11-14T08:25:00Z',
          integrityCheckPassed: true,
        },
        {
          stage: 'LAB_INTAKE_VERIFICATION',
          custodianId: isEU ? 'NL-RvA-DFIR-4421' : 'US-ANAB-DFIR-8814',
          tamperEvidentBagSealId: 'SEAL-TE-2026-009184',
          timestampUtc: '2026-11-14T09:40:00Z',
          integrityCheckPassed: true,
        },
        {
          stage: 'POST_ACQUISITION_RESEAL_VAULT',
          custodianId: isEU ? 'NL-RvA-DFIR-4421' : 'US-ANAB-DFIR-8814',
          previousSealId: 'SEAL-TE-2026-009184',
          tamperEvidentBagSealId: 'SEAL-TE-2026-009211',
          timestampUtc: '2026-11-14T11:32:00Z',
          integrityCheckPassed: true,
        },
      ],
    },
    validationProvenance: {
      ukFsrSection97_4: {
        validatedParserVersion: '4.2.1-lawful-cftt33',
        executedParserVersion: '4.2.1-lawful-cftt33',
        validatedOsBuild: isEU ? '23B85' : 'BP2A.260305.019',
        targetDeviceOsBuild: isEU ? '23B85' : 'BP2A.260305.019',
        postPatchRevalidationComplete: true,
        validatedAtUtc: '2026-11-10T14:00:00Z',
      },
      nistCftt: {
        cfttVersion: '3.3.1',
        corpusId: isEU ? 'NIST-CFTT-MOBILE-IOS26-V3.3.1' : 'NIST-CFTT-MOBILE-AND16-V3.3.1',
        corpusDigestSha512: crypto
          .createHash('sha512')
          .update(`${keyPrefix}:nist-cftt-3.3.1-corpus`, 'utf8')
          .digest('hex'),
        passRatePct: 99.92,
      },
      ukFsrSection31_3: {
        complianceStatus: 'COMPLIANT',
        declarationText:
          'I confirm that the forensic digital examination activities reported herein comply in full with the Forensic Science Regulator Code of Practice Version 2 (§31.3 and §97.4).',
        responsibleIndividual: isEU ? 'Dr. Hendrik van der Berg' : 'Morgan E. Vance, CCE, GCFA',
        signedAtUtc: '2026-11-14T11:30:00Z',
      },
      iso17025Lab: {
        accreditationBody: isEU ? 'RvA (Raad voor Accreditatie)' : 'ANAB',
        accreditationNumber: isEU ? 'L146' : 'FT-0412',
        labName: isEU
          ? 'Netherlands Sovereign Digital Forensics Laboratory'
          : 'Federal Digital Evidence Examination Unit',
        scopeIncludesDigitalForensics: true,
        validUntilUtc: '2028-12-31T23:59:59Z',
      },
      schemaPinning: {
        osArtifactSchemaFamily: isEU ? 'IOS_SEGB_V2' : 'ANDROID_PROJECT_MAINLINE',
        pinnedSchemaVersion: isEU ? 'Apple-Biome-SEGB-v2.4.1' : 'Android-Mainline-APEX-2026.11',
        schemaDigestSha512: crypto
          .createHash('sha512')
          .update(`${keyPrefix}:schema-pin-v1`, 'utf8')
          .digest('hex'),
        unknownFieldsPolicy: 'PRESERVE_RAW_AND_FLAG',
      },
      reproducibility: {
        deterministicBuildDigestSha512: crypto
          .createHash('sha512')
          .update(`${keyPrefix}:parser-build-4.2.1`, 'utf8')
          .digest('hex'),
        run1OutputHashSha512: crypto
          .createHash('sha512')
          .update(`${keyPrefix}:deterministic-parse-out`, 'utf8')
          .digest('hex'),
        run2OutputHashSha512: crypto
          .createHash('sha512')
          .update(`${keyPrefix}:deterministic-parse-out`, 'utf8')
          .digest('hex'),
        bitExactReproducible: true,
      },
    },
    evaluativeInterpretation: {
      iso21043_4: {
        prosecutionHypothesis:
          'H_user: The scoped communications were authored directly by the device custodian during authenticated user sessions.',
        alternativeHypothesis:
          'H_implant: The scoped communications were injected remotely by spyware, an unauthorized implant, or OS database corruption.',
        pEvidenceGivenHUser: 0.94,
        pEvidenceGivenHImplant: 0.0047,
        likelihoodRatio: 200,
        verbalScale: 'Moderately strong support for H_user over H_implant (ENFSI / ISO 21043-4)',
      },
      sentinel360Telemetry: {
        engine: 'SYZ-SENTINEL-360 v2.1 (Offline Zero-Telemetry)',
        mvtIocScanCompleted: true,
        iocCorpusVersion: 'STIX-2.1-MVT-2026.11',
        hardwareAttestationChecked: true,
        hardwareAttestationSource: isEU
          ? 'iOS_SEP_AND_SHUTDOWN_LOG'
          : 'ANDROID_STRONGBOX_KEYMINT_VERIFIED_BOOT',
        spywareIndicatorsFound: 0,
        trojanDefenseReconciled: true,
        telemetryDigestSha512: crypto
          .createHash('sha512')
          .update(`${keyPrefix}:sentinel360-clean-scan`, 'utf8')
          .digest('hex'),
      },
      iso21043_5Limitations: {
        present: true,
        statement:
          'Per ISO 21043-5, the absence of a forensic artifact or spyware indicator does not prove non-occurrence; findings are strictly bounded by warrant date/app scope, device retention policies, and validated parser coverage.',
        scopeLimitations: [
          'Examination restricted strictly to warrant-authorized date range and enumerated applications.',
          'Out-of-scope partitions remain encrypted under M-of-N ML-KEM-1024 judicial escrow and were not examined.',
          'Ephemeral memory-only state prior to seizure cannot be reconstructed from persistent storage.',
        ],
      },
      veritasMediaAuthenticity: {
        engine: 'SYZ-VERITAS-C2PA v2.1',
        c2paSpecVersion: '2.1.0',
        prnuSensorCheckStatus: 'VERIFIED_MATCH',
        audioSpectralCheckStatus: 'VERIFIED_AUTHENTIC',
        overallVerdict: 'AUTHENTIC_VERIFIED',
        manifestDigestSha512: crypto
          .createHash('sha512')
          .update(`${keyPrefix}:veritas-c2pa-manifest`, 'utf8')
          .digest('hex'),
      },
      aiGovernance: {
        aiAssistedAnalysisUsed: true,
        euAiActAnnexIIICompliant: true,
        dutchJudicialAiCompliant: true,
        humanOversightReviewer: isEU ? 'Dr. Hendrik van der Berg' : 'Morgan E. Vance, CCE, GCFA',
        modelIdentifier: 'syzygy-offline-triage-local-7b',
        modelVersion: '2026.10-airgapped',
        aiGeneratedLeads: [
          {
            leadId: 'LEAD-001',
            summary: 'Chronological cluster of scoped message timestamps flagged for manual examiner review.',
            evidentiaryRole: 'INVESTIGATIVE_LEAD_ONLY',
            humanVerified: true,
            inlineSourceCitations: [
              {
                nodeId: ids.artifact,
                locator: 'messages.db:row_412@2026-11-12T19:04:11Z',
              },
            ],
          },
        ],
      },
      leadProofSeparation: {
        strictSeparationEnforced: true,
        investigativeLeadsExcludedFromEvidentiaryWeight: true,
        courtExhibits: [
          {
            exhibitId: isEU ? 'EXH-NL-2026-01' : 'EXH-SDNY-2026-01',
            nodeId: ids.artifact,
            verificationBasis: 'DETERMINISTIC_FORENSIC_ARTIFACT',
            aiLeadPromotedDirectly: false,
          },
        ],
      },
    },
  };

  return sealSampleBundle(unsignedBundle, keyPrefix);
}

/**
 * Create a deterministically tampered / noncompliant forensic bundle that fails
 * critical courtroom rules including CV-007 (SHA-512 tamper), CV-017 (unauthorized
 * examiner view of sealed escrow compartment), CV-025 (stale UK FSR §97.4 validation),
 * and CV-034 (VERITAS C2PA 2.1 / PRNU / spectral synthetic media flag).
 *
 * @returns {object}
 */
export function createSampleTamperedBundle() {
  const bundle = createSampleValidBundle('EU');

  // 1. Trigger CV-017: Unauthorized examiner view event on OUT_OF_SCOPE_SEALED compartment
  bundle.judicialEscrow.unauthorizedViewCount = 1;
  bundle.judicialEscrow.accessAuditLog.push({
    eventId: 'ESC-LOG-VIOLATION-003',
    timestampUtc: '2026-11-14T11:26:00Z',
    actorId: 'examiner-unapproved-session',
    compartment: 'OUT_OF_SCOPE_SEALED',
    action: 'UNAUTHORIZED_EXAMINER_PREVIEW',
    authorized: false,
  });

  // 2. Trigger CV-025: Stale UK FSR Code v2 §97.4 OS-build validation post-patch
  bundle.validationProvenance.ukFsrSection97_4.validatedOsBuild = '23A340';
  bundle.validationProvenance.ukFsrSection97_4.targetDeviceOsBuild = '23B85';
  bundle.validationProvenance.ukFsrSection97_4.postPatchRevalidationComplete = false;

  // 3. Trigger CV-034: VERITAS C2PA 2.1 + PRNU / audio spectral synthetic media detection
  bundle.evaluativeInterpretation.veritasMediaAuthenticity.prnuSensorCheckStatus = 'MISMATCH_SYNTHETIC';
  bundle.evaluativeInterpretation.veritasMediaAuthenticity.audioSpectralCheckStatus = 'SYNTHETIC_DETECTED';
  bundle.evaluativeInterpretation.veritasMediaAuthenticity.overallVerdict = 'SUSPECT_SYNTHETIC_OR_TAMPERED';

  // 4. Trigger CV-007 (plus CV-008 / CV-009 / CV-010 / CV-011):
  // Payload altered after cryptographic sealing without re-sealing (tampered exhibit).
  bundle['@graph'][3].fileName = 'exhibit_01_ALTERED_POST_SEAL.tar';

  return bundle;
}

// ===========================================================================
// Output Formatters: OASIS SARIF 2.1.0 & Plain-Text Courtroom Report
// ===========================================================================

function severityToSarif(severity, status) {
  if (status === 'WARN') return { level: 'warning', score: '5.0' };
  switch (severity) {
    case 'CRITICAL':
      return { level: 'error', score: '9.5' };
    case 'HIGH':
      return { level: 'error', score: '7.8' };
    case 'MEDIUM':
      return { level: 'warning', score: '5.5' };
    default:
      return { level: 'note', score: '3.0' };
  }
}

/**
 * Format a verifyCaseBundle() report as an OASIS SARIF 2.1.0 document.
 * All 36 statutory rules appear under runs[0].tool.driver.rules; non-passing findings
 * (FAIL / WARN) are emitted under runs[0].results.
 *
 * @param {object} report
 * @param {string} [targetFile='case-bundle.json']
 * @returns {object}
 */
export function formatSarif(report, targetFile = 'case-bundle.json') {
  const ruleIndexMap = new Map();
  const sarifRules = CASE_VERIFY_RULES.map((rule, idx) => {
    ruleIndexMap.set(rule.id, idx);
    const { level, score } = severityToSarif(rule.severity, 'FAIL');
    return {
      id: rule.id,
      name: `${rule.id.replace(/-/g, '')}_${rule.family}`,
      shortDescription: { text: rule.title },
      fullDescription: { text: rule.description },
      helpUri: `${REPO_URL}#36-rule-courtroom-verification-catalog`,
      help: {
        text: `Statutory Basis: ${rule.statutoryBasis}. Remediation: ${rule.remediation}`,
        markdown: `**Family:** \`${rule.family}\`  \n**Severity:** \`${rule.severity}\`  \n**Statutory Basis:** ${rule.statutoryBasis}  \n\n### Remediation\n${rule.remediation}`,
      },
      defaultConfiguration: { level },
      properties: {
        family: rule.family,
        statutoryBasis: rule.statutoryBasis,
        tags: ['dfir', 'courtroom-evidence', 'pqc', rule.family.toLowerCase(), ...rule.tags],
        precision: 'very-high',
        'security-severity': score,
      },
    };
  });

  const normalizedUri = String(targetFile || 'case-bundle.json').replace(/^\/+/, '');

  const sarifResults = (report.findings || [])
    .filter((f) => f.status !== 'PASS')
    .map((f) => {
      const { level } = severityToSarif(f.severity, f.status);
      const fingerprint = crypto
        .createHash('sha256')
        .update(`${f.ruleId}:${normalizedUri}:${f.status}:${f.evidence}`)
        .digest('hex')
        .slice(0, 32);

      return {
        ruleId: f.ruleId,
        ruleIndex: ruleIndexMap.get(f.ruleId) ?? 0,
        level,
        message: {
          text: `[${f.status}] ${f.title} (${f.statutoryBasis}). Evidence: ${f.evidence}${f.remediation ? ` Remediation: ${f.remediation}` : ''}`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: normalizedUri },
              region: { startLine: 1 },
            },
          },
        ],
        partialFingerprints: {
          primaryLocationLineHash: fingerprint,
        },
        properties: {
          family: f.family,
          status: f.status,
          severity: f.severity,
          statutoryBasis: f.statutoryBasis,
        },
      };
    });

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            organization: PACKAGE_AUTHOR,
            informationUri: REPO_URL,
            rules: sarifRules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            endTimeUtc: report.checkedAtIso || new Date().toISOString(),
          },
        ],
        results: sarifResults,
        properties: {
          verdict: report.verdict,
          ok: report.ok,
          scorePct: report.scorePct,
          passedCount: report.passedCount,
          failedCount: report.failedCount,
          warningCount: report.warningCount,
          totalRules: report.totalRules,
          computedDigests: report.computedDigests,
        },
      },
    ],
  };
}

/**
 * Format a verifyCaseBundle() report as a clear plain-text courtroom verification dossier.
 *
 * @param {object} report
 * @returns {string}
 */
export function formatTextReport(report) {
  const lines = [
    '================================================================================',
    `SYZYGY COURTROOM EVIDENCE VERIFICATION REPORT (${PACKAGE_NAME} v${report.verifierVersion})`,
    '================================================================================',
    `Verdict         : ${report.verdict}`,
    `Admissibility   : ${report.ok ? 'PASS (VERIFIED)' : 'FAIL (REJECTED / STRICT VIOLATION)'}`,
    `Score           : ${report.scorePct}% (${report.passedCount}/${report.totalRules} PASS | ${report.warningCount} WARN | ${report.failedCount} FAIL)`,
    `Checked At UTC  : ${report.checkedAtIso}`,
  ];

  if (report.computedDigests) {
    lines.push(
      '--------------------------------------------------------------------------------',
      'RECOMPUTED DUAL-PQC CANONICAL DIGESTS (node:crypto):',
      `  SHA-512       : ${report.computedDigests.sha512}`,
      `  SHA3-512      : ${report.computedDigests.sha3_512}`,
      `  Dual-Combiner : ${report.computedDigests.dualCombiner}`,
      `  Canonical Len : ${report.computedDigests.canonicalByteLength} bytes UTF-8`
    );
  }

  lines.push(
    '--------------------------------------------------------------------------------',
    'STATUTORY AUDIT FAMILY SUMMARY (6 FAMILIES x 6 RULES = 36):'
  );

  for (const fam of RULE_FAMILIES) {
    const meta = RULE_FAMILY_METADATA[fam];
    const famFindings = (report.findings || []).filter((f) => f.family === fam);
    const p = famFindings.filter((f) => f.status === 'PASS').length;
    const w = famFindings.filter((f) => f.status === 'WARN').length;
    const fl = famFindings.filter((f) => f.status === 'FAIL').length;
    const statusTag = fl > 0 ? 'FAIL' : w > 0 ? 'WARN' : 'PASS';
    lines.push(
      `  [${statusTag}] ${fam.padEnd(24)} (${meta.ruleRange}) : ${p}/6 PASS | ${w} WARN | ${fl} FAIL`
    );
  }

  const nonPassing = (report.findings || []).filter((f) => f.status !== 'PASS');
  lines.push('--------------------------------------------------------------------------------');
  if (nonPassing.length === 0) {
    lines.push('ALL 36 STATUTORY COURTROOM VERIFICATION RULES PASSED (0 FAILURES, 0 WARNINGS).');
  } else {
    lines.push(`NON-PASSING FINDINGS (${nonPassing.length}):`);
    for (const f of nonPassing) {
      lines.push(
        '',
        `[${f.status} / ${f.severity}] ${f.ruleId} (${f.family}) — ${f.title}`,
        `  Statutory Basis : ${f.statutoryBasis}`,
        `  Evidence        : ${f.evidence}`,
        `  Remediation     : ${f.remediation || 'Review and remediate non-compliance.'}`
      );
    }
  }

  lines.push(
    '',
    '================================================================================',
    `Maintained under Apache-2.0 by ${PACKAGE_AUTHOR}`,
    '100% Lawful Warrant/Consent-Authorized Zero-Exploit Verification Only',
    '================================================================================'
  );

  return `${lines.join('\n')}\n`;
}

/**
 * Format a verifyCaseBundle() report as a CycloneDX 1.6 Cryptography Bill of Materials (CBOM)
 * dynamically reflecting the cryptographic primitives verified in the UCO/CASE bundle.
 *
 * @param {object} report
 * @param {string} [targetFile='case-bundle.json']
 * @param {object} [bundle]
 * @returns {object}
 */
export function formatCycloneDxCbom(report, targetFile = 'case-bundle.json', bundle = undefined) {
  const byId = new Map((report?.findings || []).map((f) => [f.ruleId, f]));
  const components = [
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto-sha512',
      name: 'SHA-512',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'hash',
          parameterSetIdentifier: '512',
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 2,
        },
        oid: '2.16.840.1.101.3.4.2.3',
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto-sha3-512',
      name: 'SHA3-512',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'hash',
          parameterSetIdentifier: '512',
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 2,
        },
        oid: '2.16.840.1.101.3.4.2.10',
      },
    },
  ];

  if (byId.get('CV-010')?.status === 'PASS') {
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': 'crypto-ml-dsa-87',
      name: 'ML-DSA-87',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'signature',
          parameterSetIdentifier: '87',
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
        oid: '2.16.840.1.101.3.4.3.19',
      },
    });
  }

  if (byId.get('CV-011')?.status === 'PASS') {
    const slhAlgo = String(bundle?.signatures?.slhDsa256s?.algorithm || 'SLH-DSA-SHAKE-256s');
    const isSha2 = /SHA2-/i.test(slhAlgo);
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': 'crypto-slh-dsa-256s',
      name: isSha2 ? 'SLH-DSA-SHA2-256s' : 'SLH-DSA-SHAKE-256s',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'signature',
          parameterSetIdentifier: '256s',
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
        oid: isSha2 ? '2.16.840.1.101.3.4.3.24' : '2.16.840.1.101.3.4.3.30',
      },
    });
  }

  if (byId.get('CV-016')?.status === 'PASS') {
    components.push(
      {
        type: 'cryptographic-asset',
        'bom-ref': 'crypto-ml-kem-1024',
        name: 'ML-KEM-1024',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'kem',
            parameterSetIdentifier: '1024',
            classicalSecurityLevel: 256,
            nistQuantumSecurityLevel: 5,
          },
          oid: '2.16.840.1.101.3.4.4.3',
        },
      },
      {
        type: 'cryptographic-asset',
        'bom-ref': 'crypto-aes-256-gcm',
        name: 'AES-256-GCM',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'ae',
            parameterSetIdentifier: '256',
            classicalSecurityLevel: 256,
            nistQuantumSecurityLevel: 2,
          },
          oid: '2.16.840.1.101.3.4.1.46',
        },
      },
    );
  }

  const uuidHex = crypto
    .createHash('sha256')
    .update(`${PACKAGE_NAME}:${targetFile}:${report?.computedDigests?.dualCombiner || 'none'}`)
    .digest('hex');
  const serialNumber = `urn:uuid:${uuidHex.replace(/^(.{8})(.{4})(.{3})(.{3})(.{12}).*$/, '$1-$2-4$3-a$4-$5')}`;

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            publisher: PACKAGE_AUTHOR,
          },
        ],
      },
      component: {
        type: 'data',
        name: String(targetFile || 'case-bundle.json'),
        properties: [
          { name: 'syzygy:case:verdict', value: String(report?.verdict || 'UNKNOWN') },
          { name: 'syzygy:case:scorePct', value: String(report?.scorePct ?? 0) },
          { name: 'syzygy:case:passedRules', value: `${report?.passedCount ?? 0}/${report?.totalRules ?? 36}` },
        ],
      },
    },
    components,
  };
}


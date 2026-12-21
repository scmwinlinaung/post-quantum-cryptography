// Registry parity: the Dart package (lib/src/registry.dart) and the npm
// package (src/registry.ts) must describe the same algorithm table — names,
// FIPS references, and every byte length. A divergence means the twins' docs
// and length assertions would drift apart, so CI blocks it.
//
// Phase 0: neither registry exists yet; the script reports that and exits 0
// so the CI gate activates automatically once Phase 1 lands both files.
//
//   node scripts/check-registry-parity.mjs

import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const DART_REGISTRY = join(ROOT, 'packages', 'post_quantum_cryptography', 'lib', 'src', 'registry.dart');
const TS_REGISTRY = join(ROOT, 'packages', 'post-quantum', 'src', 'registry.ts');

if (!existsSync(DART_REGISTRY) || !existsSync(TS_REGISTRY)) {
  const missing = [DART_REGISTRY, TS_REGISTRY].filter((p) => !existsSync(p));
  console.log(`SKIP: registry parity — missing ${missing.map((p) => p.replace(ROOT + '/', '')).join(', ')}`);
  console.log('      (activates automatically when Phase 1 lands both registries)');
  process.exit(0);
}

// Extract AlgorithmInfo rows: expect each registry to define, per algorithm,
// name, family, fips, and the byte lengths, e.g.
//   dart: AlgorithmInfo( name: 'ml-kem768', family: 'kem', fips: 'FIPS 203', seedLength: 64, publicKeyLength: 1184, ...)
//   ts:   { name: 'ml-kem768', family: 'kem', fips: 'FIPS 203', seedLength: 64, publicKeyLength: 1184, ... }
//
// Records are parsed as BLOCKS, not lines: dart format wraps long records
// onto multiple lines, and a line-based parse once read zero dart rows off a
// perfectly healthy registry — blocking a release with 20 bogus divergences.
// A block runs from its opener to the first closer; declarations that carry
// a `;` before the closer (the AlgorithmInfo class body) are skipped, and
// blocks without a parseable `name:` value are skipped too.
const FIELD = /(name|family|fips|seedLength|publicKeyLength|secretKeyLength|cipherTextLength|sharedSecretLength|signatureLength)\s*:\s*(?:'([^']*)'|"([^"]*)"|(\d+))/g;

function extractFields(block) {
  const row = {};
  for (const m of block.matchAll(FIELD)) {
    row[m[1]] = m[4] !== undefined ? parseInt(m[4], 10) : (m[2] ?? m[3]);
  }
  return row.name !== undefined ? row : null;
}

function parseBlocks(path, opener, closer) {
  const rows = {};
  const pieces = readFileSync(path, 'utf8').split(opener).slice(1);
  for (const piece of pieces) {
    const end = piece.indexOf(closer);
    if (end === -1) continue;
    const block = piece.slice(0, end);
    if (block.includes(';')) continue; // declaration body, not a record
    const row = extractFields(block);
    if (row) rows[row.name] = row;
  }
  return rows;
}

const dartRows = parseBlocks(DART_REGISTRY, 'AlgorithmInfo(', ')');
const tsRows = parseBlocks(TS_REGISTRY, '{', '}');

const problems = [];
const allNames = [...new Set([...Object.keys(dartRows), ...Object.keys(tsRows)])].sort();
for (const name of allNames) {
  const d = dartRows[name];
  const t = tsRows[name];
  if (!d || !t) {
    problems.push(`${name}: only in ${!d ? 'dart' : 'ts'} registry`);
    continue;
  }
  for (const key of new Set([...Object.keys(d), ...Object.keys(t)])) {
    if (String(d[key]) !== String(t[key])) {
      problems.push(`${name}.${key}: dart=${d[key]} ts=${t[key]}`);
    }
  }
}

if (problems.length > 0) {
  console.error(`registry parity FAILED (${problems.length} divergence(s)):`);
  for (const p of problems) console.error(`  - ${p}`);
  process.exit(1);
}
console.log(`registry parity: ${allNames.length} algorithm(s) identical across dart and ts`);

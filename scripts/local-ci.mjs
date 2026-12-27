// Local pre-push gate: replicates every .github/workflows job step locally so
// failures surface BEFORE the push instead of silently (or loudly) in CI.
//   node scripts/local-ci.mjs [--fast]
// --fast skips the two full language test suites (run them before real
// pushes; --fast covers builds, typechecks, analyze, parity, golden, fuzz).
// Exit code: 0 = every gate green, 1 = at least one gate failed. Gates run
// sequentially; a failing gate is reported and the run continues so you see
// ALL failures in one pass.
import { execSync, spawnSync } from 'node:child_process';
import { EOL } from 'node:os';

const fast = process.argv.includes('--fast');
const ROOT = new URL('..', import.meta.url).pathname;

const results = [];
let failed = 0;

function gate(name, cmd, opts = {}) {
  const cwd = joinRoot(opts.cwd ?? '.');
  process.stdout.write(`==> ${name}${EOL}`);
  const t0 = Date.now();
  const r = spawnSync(cmd, {
    cwd,
    shell: true,
    stdio: opts.quiet ? 'pipe' : 'inherit',
    encoding: 'utf8',
  });
  const ok = r.status === 0;
  if (!ok) {
    failed++;
    if (opts.quiet) {
      process.stdout.write(r.stdout ?? '');
      process.stderr.write(r.stderr ?? '');
    }
  }
  results.push({ name, ok, secs: ((Date.now() - t0) / 1000).toFixed(0) });
  return ok;
}

function joinRoot(p) {
  return p === '.' ? ROOT : `${ROOT}${p}`;
}

const gates = [
  ['dart pub get', 'dart pub get', { cwd: 'packages/post_quantum_cryptography', quiet: true }],
  ['dart analyze --fatal-infos', 'dart analyze --fatal-infos', { cwd: 'packages/post_quantum_cryptography', quiet: true }],
  ['dart format --set-exit-if-changed (lib+test+bin)', 'dart format --set-exit-if-changed lib test bin', { cwd: 'packages/post_quantum_cryptography', quiet: true }],
  ['npm ci-equivalent (npm install)', 'npm install', { quiet: true }],
  ['no node: imports in TS src', '! grep -rEn "(from|require\\()[\'\\"]node:" packages/post-quantum/src', { quiet: true }],
  ['tsc --noEmit (TS twin)', '../../node_modules/.bin/tsc --noEmit', { cwd: 'packages/post-quantum', quiet: true }],
  ['build TS twin (dist)', 'npm run build -w @winlinaung/post-quantum', { quiet: true }],
  ['build demo-web (tsc + vite)', 'npm run build -w @winlinaung/demo-web', { quiet: true }],
  ['cross-check (dart==js)', 'node scripts/cross-check.mjs', { quiet: true }],
  ['gen-golden --check', 'node scripts/gen-golden.mjs --check', { quiet: true }],
  ['registry parity', 'node scripts/check-registry-parity.mjs', { quiet: true }],
  ['suite parity (HPKE ids)', 'node scripts/check-suite-parity.mjs', { quiet: true }],
  ['fuzz', 'node scripts/fuzz.mjs', { quiet: true }],
];

if (!fast) {
  gates.push(
    ['dart test (full, randomized)', 'dart test --test-randomize-ordering-seed=random', { cwd: 'packages/post_quantum_cryptography' }],
    ['npm test (full TS suite)', 'npm test -w @winlinaung/post-quantum'],
  );
}

// Flutter demo gates — skipped with a warning when the toolchain is absent.
let hasFlutter = true;
try {
  execSync('flutter --version', { stdio: 'pipe' });
} catch {
  hasFlutter = false;
  results.push({ name: 'flutter analyze/test (toolchain not found — SKIPPED)', ok: true, secs: '0' });
}
if (hasFlutter) {
  gates.push(
    ['flutter pub get', 'flutter pub get', { cwd: 'apps/demo_flutter', quiet: true }],
    ['flutter analyze --fatal-infos', 'flutter analyze --fatal-infos', { cwd: 'apps/demo_flutter', quiet: true }],
    ['flutter test', 'flutter test', { cwd: 'apps/demo_flutter', quiet: true }],
  );
}

for (const [name, cmd, opts] of gates) gate(name, cmd, opts);

process.stdout.write(`${EOL}== local-ci summary ==${EOL}`);
for (const r of results) {
  process.stdout.write(` ${r.ok ? 'PASS' : 'FAIL'}  (${r.secs}s)  ${r.name}${EOL}`);
}
process.exit(failed === 0 ? 0 : 1);

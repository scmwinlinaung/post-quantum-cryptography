import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    // CI runners are ~2x slower than a dev machine and the ML-DSA ACVP
    // sigGen loop alone needs ~9 s there — the 5 s default timed it out.
    // Raise the ceiling for every test; per-test overrides (the SLH-DSA
    // s-variant suites declare hours) still win.
    testTimeout: 120_000,
  },
});

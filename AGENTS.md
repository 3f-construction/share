# Agent & Contributor Guidelines — 3F Secure Share

## Formal Security Laws (Bend 2)

This repository uses [Bend 2](https://bend-lang.com/) to mathematically verify critical account-integrity, access-control, concurrency-fencing, and zero-knowledge security invariants.

- **`LAWS.bend`** is the human-owned formal security specification. **Do NOT weaken, relax, or delete laws in `LAWS.bend` to make a failing proof pass.** Any change to `LAWS.bend` must be explicitly requested and reviewed as a security specification change.
- **`security/policy.bend`** defines the pure security policy kernel compiled into `src/shared/security-policy.bend.mjs` and enforced at runtime in the Cloudflare Worker.
- **`PROOF.bend`** contains the machine-checked proofs of every law in `LAWS.bend`.
- Before committing any change touching `security/policy.bend`, `LAWS.bend`, or `PROOF.bend`:
  1. Run `BEND_NO_TELEMETRY=1 bend PROOF.bend --check-only` and confirm it outputs `ALL PROOFS CHECK`.
  2. Recompile the ES module: `BEND_NO_TELEMETRY=1 bend security/policy.bend -o src/shared/security-policy.bend.mjs`.
  3. Run `npm run typecheck && npm test && npm run build`.
- CI runs `Bend Formal Security Proofs` on every PR and merge to `main`, checking both `ALL PROOFS CHECK` and zero drift between `security/policy.bend` and `src/shared/security-policy.bend.mjs`.

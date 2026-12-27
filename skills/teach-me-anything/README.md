# Teach Me Anything (`teach-me-anything` v1.1.1)

**Ephemeral-by-default developer learning skill for understanding PR diffs, codebases, failures, and technical specs before approving or changing code.**

- **Primary Wedge:** Understand This Change / Codebase (prediction-first diagnostic -> minimum relevant `path:line` trace -> transfer check on 1 unseen edge case).
- **Zero-Egress & Ephemeral Default:** Runs in memory with zero disk writes unless the learner explicitly opts in to local spaced repetition (`1d -> 4d -> 14d`).
- **Strict Opt-In Consent Gate:** Every mutating command in [`scripts/profile_ops.mjs`](./scripts/profile_ops.mjs) (`init-gitignore`, `write-global`, `write-repo`, `wipe`) requires `--confirm` and exits `2` with zero writes otherwise.
- **Privacy & Secret Firewall:** Local profiles are auto-gitignored (`0600`), capped at `<= 4,096` bytes, store zero transcripts or wrong answers, and block `.env*`, private keys, and secrets.

## Files

- [`SKILL.md`](./SKILL.md): Core skill instructions (`3,951` bytes)
- [`references/rubrics.md`](./references/rubrics.md): L1/L2/L3 rubrics, calibration tables, and opt-in `profile_ops.mjs` reference
- [`scripts/profile_ops.mjs`](./scripts/profile_ops.mjs): Optional zero-dependency Node.js 22+ local spaced-repetition profile helper
- [`test/profile_ops.test.mjs`](./test/profile_ops.test.mjs): Automated verification suite (`13/13` tests PASS)

## Quick Test

```bash
node --test test/profile_ops.test.mjs
```

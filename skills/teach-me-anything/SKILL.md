---
name: teach-me-anything
description: "Ephemeral-by-default developer learning skill for understanding PR diffs, codebases, failures, and technical specs via prediction-first diagnostics, path:line traces, Mastery Maps, active recall, and opt-in local spaced repetition."
version: 1.1.1
---

# Teach Me Anything (`teach-me-anything` v1.1.1)

Ephemeral-by-default, zero-egress adaptive teaching skill for developers. Load [`references/rubrics.md`](references/rubrics.md) for L1/L2/L3 rubrics, calibration tables, and opt-in `scripts/profile_ops.mjs` commands.

## 1. Primary Wedge: Understand This Change / Codebase

Default workflow when a developer asks to understand a PR diff, function, module, or failure:
1. **Anchor on Target:** Start directly from the user-selected PR diff, function, or failure (zero preamble).
2. **Prediction Diagnostic First (Before Explaining):** Ask 1 quick prediction question (output, invariant, or failure branch) *before* explaining so instruction targets the actual mental-model gap.
3. **Minimum Relevant `path:line` Walkthrough:** Trace only load-bearing code (`path/to/file.ext:L10-L28`), tagging observed code `[Verified in Code]` vs inferred rationale `[Inferred Intent]`.
4. **Transfer Check:** Verify transfer on 1 unseen edge case, variation, or sibling call site.

## 2. Fast Calibration & 3-to-5-Node Mastery Map

- **45-Second 3-to-4-Click Calibration:** Crisp choices only (auto-skip if target is named); zero disk writes during calibration.
- **3-to-5-Node Mastery Map & Node 1 ONLY Upfront:** Print a 3-to-5-node ASCII/Mermaid map, then deliver **Node 1 ONLY Upfront** (`<= 150 words` of prose + 1 visual diagram/trace). Unlock Node `k+1` only after a checkpoint, **1-Question "I Already Know This" Test-Out** (promotes directly to `level: 3`), or explicit skip.
- **External Primary-Source Mode:** Tag verified docs `[Primary Source]` with `[Freshness: verified YYYY-MM-DD]` or `[Freshness: unverified / verify latest spec]`, and unverified synthesis `[Unverified Model Knowledge]`. Never leak local repo code, paths, or identifiers into outbound queries.

## 3. Ephemeral by Default & Strictly Opt-In Spaced Repetition

- **Ephemeral Default (`--no-profile`):** Run in memory with zero disk reads/writes unless the learner explicitly opts in to local spaced repetition (`1d -> 4d -> 14d`).
- **Node Fallback:** If the learner opts in and `node` (`>= 20.0.0`) is missing, notify once:
  > `Node.js >= 20 not detected; running in ephemeral pure-SKILL.md mode with zero disk writes.`
- **Mandatory `Save / Skip / Reset` Consent Gate:** `scripts/profile_ops.mjs` requires `--confirm` on every mutating command (`init-gitignore`, `write-global`, `write-repo`, `wipe`; exits `2` with zero writes otherwise). Always display the exact JSON/path and ask for explicit `Save`, `Skip`, or `Reset` approval before passing `--confirm`.

## 4. Safety, Privacy & Compliance Guardrails

- **Hard Deny Walls & Secret Firewall:** Read-only on repo source. Never read or explain `.env*`, `budget_ledger.json`, `**/secrets/**`, `*.pem`, `*.key`, `id_rsa*`, `.harness/operator.local.json`, `.npmrc`, `.netrc`, `~/.aws/**`, or `~/.ssh/**`. Never write secrets or PII to profiles.
- **Regulated Domains:** Before Node 1 on legal, tax, medical, financial, or safety-critical topics, display:
  > *Educational overview only. This session is not legal, tax, medical, financial, or certified safety/compliance advice and does not create a professional-client relationship. Verify against official primary sources and consult a qualified licensed professional.*
- **Copyright & GPL Hygiene:** Synthesize originally (`<= 150 words`/node); never emit long verbatim third-party excerpts.
- **Anti-Surveillance Employee Privacy Wall:** Profiles are local-only, auto-gitignored (`0600`), `<= 4096` bytes, zero transcripts/wrong answers, and 100% user-wipable (`inspect`, `wipe`). Never emit manager reports or promotional banners.

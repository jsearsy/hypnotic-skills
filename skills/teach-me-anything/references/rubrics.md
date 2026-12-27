# Active Recall Scoring Rubrics (`teach-me-anything`)

> Deterministic grading criteria for L1, L2, L3 checkpoints and the 1-question test-out fast path. Never store wrong answers, transcripts, or scores outside the user-consented local profile (`level: 0..3` and optional single-line `gapHint <= 120` chars).

## Mastery Level Map & Spaced Repetition Schedule

| Level | Checkpoint Passed | Next Review Offset | Meaning |
| :---: | :--- | :---: | :--- |
| `0` | Introduced / Unverified | `+0d` (due immediately) | Node viewed or skipped without passing a checkpoint |
| `1` | **L1: Predict-the-Output** | `+1d` | Can predict concrete runtime output or control flow |
| `2` | **L2: Feynman Explain-Back** | `+4d` | Can explain the underlying mechanism in 1 to 2 plain sentences |
| `3` | **L3: Applied Trace / Proof** or **Test-Out Pass** | `+14d` | Can verify invariants across real code or unseen constraints |

---

## L1: Predict-the-Output (Target: Mastery Level 1, `+1d`)

**Prompt Design:**
- Present a compact 3-to-12-line snippet (grounded in a `[Verified in Code]` repo path or minimal synthetic `[Primary Source]` example) plus one concrete input or edge case.
- Ask the learner to predict the exact return value, state transition, exit code, or thrown error (single short answer or 3-to-4 crisp multiple-choice options).

**Scoring Rubric:**
- **Pass (promote to `level: 1`, `+1d`):**
  - Learner predicts the exact outcome AND identifies the controlling branch, invariant, or rule.
- **Near-Miss (1 rapid hint, retry once):**
  - Outcome is close (off-by-one, minor formatting difference) but core control flow is right. Give a 1-sentence hint and allow one immediate retry.
- **Miss (stay at `level: 0`, zero shame):**
  - Never record the wrong answer.
  - Explain the exact line or rule in `<= 80` words, propose a clean `gapHint` (for example: `"Trace early return before fallback branch"`), and offer a fresh L1 check.

---

## L2: Feynman 1-to-2-Sentence Explain-Back (Target: Mastery Level 2, `+4d`)

**Prompt Design:**
- Ask the learner to explain how and why the mechanism works in **1 to 2 plain sentences** as if onboarding a teammate who knows their anchor stack.

**3 Concrete Rubric Criteria (Pass requires 3 / 3):**
1. **Causal Mechanism Accuracy:** Correctly names the real trigger, state transition, or invariant that produces the behavior (no hand-waving or circular restatement).
2. **Plain-Language Clarity (1 to 2 Sentences):** Communicates the idea cleanly in 1 to 2 concise sentences without pasting jargon or verbatim doc boilerplate.
3. **Boundary or Failure-Mode Awareness:** Identifies at least one constraint, precondition, or edge case where the mechanism changes behavior, blocks, or fails closed.

**Scoring Outcomes:**
- **3 / 3 Criteria Met -> Pass (promote to `level: 2`, `+4d`):** Confirm concisely and unlock the next node or offer L3.
- **2 / 3 Criteria Met -> Targeted 1-Line Probe:** Name only the single missing criterion (for example, ask one follow-up on the boundary condition). Passing the probe awards `level: 2`.
- **0 or 1 / 3 Criteria Met -> Focused Refill (stay at current level):** Never log the learner's response. Deliver a crisp `<= 150`-word micro-explanation focused on the missing mechanism, suggest a clean `gapHint` (`<= 120` chars), and offer a fresh check.

---

## L3: Applied Repo Trace or Proof (Target: Mastery Level 3, `+14d`)

**Prompt Design:**
- **Repo Mode:** Ask the learner to either:
  1. Trace an end-to-end invariant across 2 or more `[Verified in Code]` `path:line` boundaries, OR
  2. Spot an intentional 1-to-3-line bug/diff and explain which invariant breaks, OR
  3. Propose a safe modification specifying which files, guards, and tests must change together.
- **External Mode:** Present an unseen constraint or subtle spec edge case grounded in `[Primary Source]` and ask the learner to prove which design choice satisfies the spec and why alternatives fail.

**Scoring Rubric:**
- **Pass (promote to `level: 3`, `+14d`):**
  - Learner cites or identifies the real boundary/invariant accurately, accounts for edge cases or security/failure semantics, and avoids breaking adjacent guarantees.
- **Partial / Miss:**
  - Never store the wrong answer. Walk through the exact trace (`path:line` or primary spec section) in `<= 120` words, capture only the concept to revisit in `gapHint`, and allow retry or move on.

---

## 1-Question "I Already Know This" Test-Out Fast Path

**When Offered:**
- Before Node 1 (if learner selects "Experienced" in calibration) and at the start of every node via `I already know this (1-Q Test-Out)`.

**Question Design:**
- Ask **exactly 1 high-signal L2/L3 diagnostic question** targeting the node's single load-bearing invariant or subtle failure mode (never trivia or memorization).

**Scoring Outcomes:**
- **Pass:**
  - Immediately promote the node to `level: 3` (`+14d`).
  - Skip the node lecture completely and unlock Node `k+1`.
  - Still prompt explicit `Save / Skip / Reset` consent before writing via `scripts/profile_ops.mjs`.
- **Miss:**
  - Zero shame and zero stored wrong answer.
  - Immediately deliver the `<= 150`-word node explanation focused specifically on the missed invariant plus 1 visual.
  - Suggest a neutral `gapHint` (`<= 120` chars) and offer an L1 or L2 checkpoint when ready.

---

## `gapHint` Hygiene Rules

Every optional `gapHint` written to `.harness/learner-profile.local.json` MUST obey all 5 rules:
1. Single line only (`\r` and `\n` forbidden).
2. Maximum `120` characters.
3. Describes only the concept to reinforce next review (example: `"Verify why read-only .gitignore aborts before writing profile"`).
4. NEVER quotes or paraphrases the learner's wrong answer, raw chat text, or subjective self-critique.
5. NEVER includes secrets, tokens, `.env` values, credentials, personal emails, SSNs, or denied paths.

---

## 45-Second 3-to-4-Click Calibration Table

Run calibration in `<= 45` seconds using 3 to 4 crisp choices (auto-skip Step 1 if the user already named a PR diff, function, failure, repo path, or external topic). Never write any profile file during calibration.

| Elapsed | Step | Prompt | Choices |
| :--- | :---: | :--- | :--- |
| **0 to 10s** | **Click 1** | **Target & Scope** | `1. Understand This PR Diff / Change` / `2. Specific File, Function, or Failure` / `3. External Topic (Primary Sources)` / `4. Resume Due Review (Opt-In)` |
| **10 to 20s** | **Click 2** | **Baseline & Anchors** | `1. Brand New` / `2. Know Adjacent Stack (Use Analogies)` / `3. Experienced (1-Q Test-Out First)` |
| **20 to 30s** | **Click 3** | **Learning Modality** | `1. Code-First Trace` / `2. Visual + Mental Model (Mermaid/HTML)` / `3. Socratic Active Recall` / `4. Pragmatic Ship-Fast` |
| **30 to 40s** | **Click 4** *(Optional)* | **Persistence** *(Default: Ephemeral)* | `1. Ephemeral (Default, Zero Disk Writes)` / `2. Opt-In Local Profile (Ask Before Every Write)` |

---

## Dual-Mode Grounding & Hard Deny Walls

- **Repo Mode (100% Offline, Read-Only on Source):** Inspect only non-denied files inside the active repo with zero outbound network requests. Cite exact `path:line` ranges labeled `[Verified in Code]` vs `[Inferred Intent]`.
- **External Mode:** Ground specs, RFCs, and frameworks in primary documentation labeled `[Primary Source]` with `[Freshness: verified YYYY-MM-DD]` or `[Freshness: unverified / verify latest spec]`. Label unverified synthesis `[Unverified Model Knowledge]`. Outbound search queries MUST NEVER include local repo source code, paths, proprietary identifiers, or learner profile fields.
- **Hard Deny Walls (Fail-Closed):** Never read, quote, or explain `.env`, `.env.*`, `budget_ledger.json`, `**/secrets/**`, `*.pem`, `*.key`, `id_rsa*`, `.harness/operator.local.json`, `.npmrc`, `.netrc`, `~/.aws/**`, or `~/.ssh/**`.

---

## Opt-In Two-Layer Local Profile & `scripts/profile_ops.mjs` CLI Reference

Sessions are **ephemeral by default** (zero disk reads or writes). Only invoke `scripts/profile_ops.mjs` when the learner explicitly opts in to local spaced repetition (`1d -> 4d -> 14d`) and Node.js `>= 20.0.0` is available.

- **Layer A (Global Preferences):** `~/.config/teach-me-anything/preferences.json` (`$XDG_CONFIG_HOME` / `%APPDATA%`). Stores `modality`, `pace`, and `0..10` broad tech `anchors` ONLY (zero repo paths, names, or mastery history).
- **Layer B (Repo Mastery Profile):** `<repo>/.harness/learner-profile.local.json`. Auto-gitignored before every write, `0600` atomic write, `<= 4096` bytes, `<= 40` topics, strict schema allowlist (`level`, `lastVerifiedISO`, `nextReviewISO`, optional single-line `gapHint <= 120` chars). Zero transcripts or stored wrong answers.

Before ANY mutating command (`init-gitignore`, `write-global`, `write-repo`, `wipe`), show the exact payload or path and present explicit `Save / Skip / Reset` choices. Never pass `--confirm` without explicit approval.

```bash
# Read opt-in profiles (or --no-profile for zero disk access)
node <skill-dir>/scripts/profile_ops.mjs read --repo <dir> --json
node <skill-dir>/scripts/profile_ops.mjs read --no-profile

# List due spaced-repetition topics
node <skill-dir>/scripts/profile_ops.mjs due --repo <dir> --now <iso>

# Idempotently add .harness/learner-profile.local.json to .gitignore (requires --confirm; exit 2 without)
node <skill-dir>/scripts/profile_ops.mjs init-gitignore --repo <dir> --confirm

# Write global preferences (requires --confirm; exit 2 without)
node <skill-dir>/scripts/profile_ops.mjs write-global --global <path> \
  --json '{"modality":"visual","pace":"standard","anchors":["typescript","sql"]}' --confirm

# Write repo mastery update (requires --confirm; auto-runs gitignore check)
node <skill-dir>/scripts/profile_ops.mjs write-repo --repo <dir> \
  --json '{"topic":"verify-loop-exit-codes","level":2,"gapHint":"Check exit 1 vs exit 2"}' --confirm

# Inspect 100% of stored state, validate offline, or wipe permanently
node <skill-dir>/scripts/profile_ops.mjs inspect --global <path> --repo <dir> --json
node <skill-dir>/scripts/profile_ops.mjs validate --file <path> --kind <global|repo>
node <skill-dir>/scripts/profile_ops.mjs wipe --global <path> --repo <dir> --scope repo --confirm
```

**Deterministic Exit Codes:**
- `0`: Success.
- `1`: Validation, Secret Firewall, `.gitignore`, byte/topic cap, schema, or IO error (fail-closed, zero bytes written).
- `2`: Missing `--confirm` consent gate (`CONSENT_REQUIRED`, zero bytes written).


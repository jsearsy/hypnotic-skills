# Falsification Playbook (`falsify-first` v1.0.0)

Reference playbook for [SKILL.md](../SKILL.md): three worked examples, three zero-code patterns, sound-artifact restraint guidance, and optional 1-line composable handoffs.

---

## 1. Worked Examples

### Worked Example 1: Timestamp / Execution Contract

**Context:** A PR claims `parseEventTimestamp(input)` accepts RFC 3339 timestamps with UTC offsets on Node.js 22+ and rejects local naive strings without timezone offsets. Authorship context: `[Same-Thread Author Bias Risk]` (disclosed because reviewer ran in the author's thread).

1. **Claim and supported environment:** `parseEventTimestamp(input)` at revision `abc1234` on Node.js 22+ parses valid RFC 3339 timestamps with explicit offsets (`Z` or `+/-HH:MM`) into epoch ms and throws `RangeError` on naive timestamps missing an offset.
2. **What result would contradict it (pre-run):**
   - Probe 1 (static + isolated eval): Passing `"2026-12-27T10:00:00"` (no offset) returns a finite epoch ms instead of throwing `RangeError`.
   - Probe 2 (DST boundary under non-UTC host `TZ`): Running under `TZ=America/New_York` changes the returned epoch ms for `"2026-12-27T10:00:00Z"`.
3. **What was checked and how we know the check can fail:**
   - Probe 1 inspected `src/time.mjs:L14-L21`, which delegates directly to `Date.parse(input)` without checking for a trailing `Z` or `[+-]\d{2}:\d{2}`. Sensitivity check: `parseEventTimestamp("not-a-date")` throws `RangeError` (known-bad), while `parseEventTimestamp("2026-12-27T10:00:00Z")` returns `1798365600000` (known-good).
   - Probe 2 was not executed because `TZ` override execution was outside the static-only session permissions.
4. **What was observed:**
   - Probe 1: `[Falsified]` via static inspection of `src/time.mjs:L14-L21` and isolated check at `abc1234`. Expected: throw `RangeError` for `"2026-12-27T10:00:00"`. Actual: `Date.parse("2026-12-27T10:00:00")` parses as local time per ECMA-262 and returns a finite number instead of `NaN`.
   - Probe 2: `[Unproven / Unknown]` (no authorized contained runtime execution under non-UTC `TZ`).
   - **Minimal Regression Pair:**
     - Failing minimal input: `"2026-12-27T10:00:00"` -> expected `RangeError`, actual finite epoch ms.
     - Neighboring valid input: `"2026-12-27T10:00:00Z"` -> expected `1798365600000`, actual `1798365600000`.
   - **Narrowed Claim Rescue:** *"On Node.js 22+, `parseEventTimestamp(input)` parses ISO 8601 date-time strings accepted by `Date.parse`, including local naive timestamps without offsets."*
     - Expansion test to reclaim the original claim: add strict RFC 3339 offset guard and assert `parseEventTimestamp("2026-12-27T10:00:00")` throws `RangeError` while `"2026-12-27T10:00:00-05:00"` returns `1798383600000`.
5. **Claim status and recommended action:** Reject-naive-timestamps claim: `[Falsified]`. Non-UTC `TZ` invariance claim: `[Unproven / Unknown]`. Action: `SHRINK & RETEST` (or fix the offset regex guard and re-verify).
6. **What remains untested:** Leap seconds (`:60`), lowercase `t`/`z`, fractional seconds beyond 3 digits, and non-UTC `TZ` host environments.
7. **Smallest next check and pass/fail rule:** Add an explicit RFC 3339 regex check before `Date.parse`; pass iff `"2026-12-27T10:00:00"` throws `RangeError` and both `"2026-12-27T10:00:00Z"` and `"2026-12-27T10:00:00+02:00"` return exact UTC epoch ms under `TZ=America/New_York`.

---

### Worked Example 2: README / Harness Command Check

**Context:** A release PR states: *"Running `npm test` verifies all published Quick Start commands in `README.md`."* Fresh reviewer session with revision `def5678`; static inspection only (no host container authorized for executing README install/run commands).

1. **Claim and supported environment:** At `def5678`, running `npm test` tests every published Quick Start command in `README.md`.
2. **What result would contradict it (pre-run):** `package.json` `scripts.test` and the test suite never parse, invoke, or assert against the CLI flags/commands shown in `README.md` Quick Start.
3. **What was checked and how we know the check can fail:** Inspected `package.json:L8` (`"test": "node --test test/unit.test.mjs"`), `test/unit.test.mjs:L1-L94`, and `README.md:L12-L28`. Sensitivity check: if a test invoked `bin/cli.mjs` with the `--strict --format json` command from `README.md:L18`, either a subprocess call or CLI entrypoint import referencing `--format` would appear in `test/`.
4. **What was observed:**
   - Default-run coverage claim: `[Falsified]` via static inspection (`package.json:L8`, `test/unit.test.mjs:L1-L94`). `npm test` imports internal helper functions directly and never executes `bin/cli.mjs` or references the README Quick Start commands (`cli check --strict --format json`).
   - Published README commands validity ("are the README commands themselves broken?"): `[Unproven / Unknown]`. Static inspection disproved *that `npm test` tested them*; it did **not** execute the README commands in a contained sandbox, so we must NOT claim the README commands are broken.
   - **Narrowed Claim Rescue:** *"Running `npm test` runs unit tests in `test/unit.test.mjs` against internal library helpers; `README.md` Quick Start CLI invocations are not yet covered by `npm test`."*
5. **Claim status and recommended action:** "Default run tested published README" -> `[Falsified]`. "Published README commands work as documented" -> `[Unproven / Unknown]`. Action: `SHRINK & RETEST`.
6. **What remains untested:** Actual runtime execution of every `README.md` Quick Start command in a clean, isolated environment.
7. **Smallest next check and pass/fail rule:** In an authorized contained environment with no network/HOME access, run each `README.md:L12-L28` command verbatim against a fixture dir; pass iff every command exits `0` with documented stdout schema, fail on any non-zero exit or unrecognized flag.

---

### Worked Example 3: Silent Deletion & Scope-Shrinkage Check

**Context:** Inspired by frontier-model overcaution and silent task substitution, an AI agent was asked to fix 1 failing JSON export edge case in a PR (`base: 9012aaa` -> `candidate: 9012bbb`). The agent reports *"All 42 tests pass!"* Fresh reviewer inspects the diff statically before accepting the edit.

1. **Claim and supported environment:** Commit `9012bbb` fixes the empty-field JSON export bug without removing existing supported fields, fixture rows, exported symbols, or untouched invariants from `9012aaa`.
2. **What result would contradict it (pre-run):** Comparing `9012aaa` vs. `9012bbb` shows any unrequested drop in: (a) fixture/schema row count, (b) exported function/key set in `src/export.mjs`, or (c) existing test assertions/cases in `test/export.test.mjs` replaced by weaker checks or skipped tests.
3. **What was checked and how we know the check can fail:** Static diff audit of `git diff --stat` and line-level hunks across `src/export.mjs`, `fixtures/records.json`, and `test/export.test.mjs`, comparing exact row counts, required keys/symbols, and assertion counts. Sensitivity check: deleting a single required key or test case immediately reduces the key/assertion count below `9012aaa`.
4. **What was observed:**
   - `[Falsified]` at `9012bbb`:
     - **Row count shrinkage:** `fixtures/records.json` dropped from `25` rows (`9012aaa`) to `22` rows (`9012bbb`); 3 unicode/null edge-case rows were silently deleted instead of fixed.
     - **Required key/symbol removal:** `src/export.mjs:L41-L48` removed the optional `metadata` key from output records and deleted exported helper `formatStrictRecord` without mention in the PR summary.
     - **Untouched invariant weakened:** `test/export.test.mjs:L63` changed `assert.deepStrictEqual(actual, expected)` to `assert.ok(actual.length > 0)`, allowing empty-field regressions to pass.
   - **Minimal Regression Pair:**
     - Failing minimal input (from deleted row #19): `{ id: "r19", label: "", metadata: { src: "a" } }` -> expected preserved `label: ""` and `metadata: { src: "a" }`, actual `metadata` omitted.
     - Neighboring valid input: `{ id: "r1", label: "ok", metadata: { src: "a" } }` -> expected both fields preserved, actual `metadata` omitted.
5. **Claim status and recommended action:** "Bug fixed without silent deletions or scope shrinkage" -> `[Falsified]`. Action: `HOLD` (fixable blocker: restore deleted rows, `formatStrictRecord`, `metadata` serialization, and strict deep-equality assertions before re-review).
6. **What remains untested:** Runtime execution of the restored 25-row fixture suite after reverting the silent deletions.
7. **Smallest next check and pass/fail rule:** Restore all 3 deleted fixture rows, `formatStrictRecord`, and `assert.deepStrictEqual`, then run `node --test test/export.test.mjs` in a contained test environment; pass iff all 25 rows match byte-for-byte with `0` skipped tests and `0` removed exports.

---

## 2. Three Zero-Code Playbook Patterns

### Pattern A: Minimal Reproducible Regression Pair

Whenever a claim is `[Falsified]`, reduce the counterexample to the smallest failing input and pair it with **1 neighboring valid case** so a second engineer can reproduce it in `< 5 min` without the original chat and drop it directly into a unit test:

```text
Failing minimal case:   <smallest in-scope input> -> expected <X>, actual <Y> (rev <sha>, <file:line>)
Neighboring valid case: <closest passing input>    -> expected <Z>, actual <Z>
```

### Pattern B: Base vs. Candidate PR Attribution Table

When both `base` and `candidate` revisions are available, run (or trace) the exact same approved check on both revisions before attributing blame:

| Base -> Candidate | Meaning | Attribution & Review Action |
| :--- | :--- | :--- |
| `Pass -> Fail` | New regression introduced by candidate | `[Falsified]` against PR; attach Pattern A minimal pair; `HOLD` or `SHRINK & RETEST` |
| `Fail -> Fail` | Inherited failure or broken test environment | Do **not** blame PR; tag `[Unproven / Unknown]` for PR delta and report pre-existing defect/precondition separately |
| `Fail -> Pass` | Candidate fixes an existing failure | Verify probe sensitivity (known-bad still fails) before claiming fix `[Survived Disproof]` |
| `Pass -> Pass` | No contradiction found by this probe | Verify probe can fail on a known-bad neighbor; only then eligible for `[Survived Disproof]` within tested limits |

### Pattern C: Narrowed Claim Rescue + Expansion Test

After disproving an overbroad claim, avoid leaving the author with only a rejection or a vacuous hedge:

1. **Reject vacuous rewrites:** Never accept *"may work in some environments"* or *"best-effort support."*
2. **State the narrowest useful evidence-backed claim:** Specify exact inputs, flags, and environment limits supported by observed evidence.
3. **Attach 1 concrete pass/fail expansion test:** Name the exact test that must pass later to reclaim the broader claim.

---

## 3. Sound-Artifact Restraint & All-Blocked `HOLD`

- **Zero filler attacks:** If 1 or 2 high-signal, sensitivity-checked probes find no contradiction on a clean artifact, stop. Do not pad up to 5 probes with style nits or speculative complaints.
- **No invented `[Falsified]` findings:** Clean artifacts with sensitive probes that find no contradiction receive `NO DISPROOF FOUND (WITHIN TESTED LIMITS)` (never `SHIP`, never a `0-100` score).
- **Mandatory `HOLD` when all decisive checks are blocked:** If every decisive probe is blocked by missing runtimes, missing permissions, or lack of host containment, output `[Unproven / Unknown]` and action `HOLD`, even if the code looks clean statically. Never promote an unrun check to `[Survived Disproof]`.

---

## 4. Optional 1-Line Composable Handoffs

Use these standalone tools independently when a review reveals a specialized gap (zero coupling; none are required by `falsify-first`):

- `cross-repo-dogfood-auditor`: Run hostile synthetic repo chaos and pre-release stripped sandbox dogfood audits for CLI/MCP developer tools.
- `agent-permission-auditor`: Audit static AI agent settings, MCP configs, hooks, and PR permission diffs locally with zero egress.
- `skill-plugin-auditor` / `ShipCheck`: Run deterministic offline lint checks on `SKILL.md`, plugin/MCP manifests, and multi-marketplace store packages.

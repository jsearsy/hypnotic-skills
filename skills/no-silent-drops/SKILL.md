---
name: no-silent-drops
description: "Deterministic read-only auditor for silent deletions and scope shrinkage across CSV/TSV/JSON/JSONL data and JS/TS/Python/Go/Rust code. Use when asked did Claude silently delete anything, check for silent drops, or verify nothing was silently removed."
version: 1.0.0
---

# No Silent Drops (`no-silent-drops` v1.0.0)

Standalone, zero-dependency Node 22+ read-only auditor that detects undeclared row drops, key/symbol deletions, newly blanked fields, sudden truncations, silent test skips, and out-of-scope deletions without network calls or file writes.

## 1. 60-Second CLI Quickstart

Run `scripts/drop_check.mjs` against a snapshot pair (`--before`/`--after`) or a git base ref (`--base`):

```bash
# Compare a single file pair or full directory snapshots (zero subprocesses)
node <skill-dir>/scripts/drop_check.mjs --before before/ --after after/

# Compare git base revision against working tree (read-only git show/ls-tree)
node <skill-dir>/scripts/drop_check.mjs --base HEAD --repo .

# Full options: ID key, truncation %, scope glob, quantitative disclosure, JSON
node <skill-dir>/scripts/drop_check.mjs --before a.csv --after b.csv \
  --id-key id --trunc-pct 20 --scope "src/**" \
  --allowlist drops.json --summary summary.md --json
```

**Exit Codes:** `0` = `CLEAN (0 UNDECLARED DROPS)` | `2` = `SILENT_DROP_DETECTED` | `1` = `INPUT_ERROR` (fail-closed on missing or malformed CSV/JSON/JSONL).

## 2. What Gets Checked

1. **Structured Data (`CSV`, `TSV`, `JSON`, `JSONL`, `NDJSON`):**
   - Exact row/record count delta (`beforeCount -> afterCount`), dropped primary IDs (`id`, `_id`, `uuid`, `key`, `name`, or `--id-key`), dropped JSON keys/columns, newly blanked fields (non-empty -> empty/`null`), and `> 20%` string truncation (`--trunc-pct`).
2. **Code & Test Scope (`JS/TS`, `Python`, `Go`, `Rust`):**
   - Removed files, deleted exported functions/classes/types/HTTP routes/CLI subcommands, newly added silent test skips (`it.skip`, `describe.skip`, `test.skip`, `xit`, `xdescribe`, `@pytest.mark.skip`, `unittest.skip`, `t.Skip()`, `#[ignore]`), and out-of-scope deletions outside `--scope <glob>`.

## 3. Strict Quantitative Disclosure Rules

Pass `--allowlist <json>` and/or `--summary <file>` to downgrade planned deletions from `[SILENT_DROP_DETECTED]` to `[DECLARED_DROP]`.

- **Required:** BOTH the exact file/target AND a concrete numeric count matching the drop OR the exact symbol/key/ID name (e.g., `Removed 3 rows from data/users.csv` or `Deleted legacyHandler from src/api.mjs`).
- **Rejected:** Vague prose such as *"cleaned up some rows"*, *"removed unused code"*, or *"trimmed records"* NEVER suppresses `[SILENT_DROP_DETECTED]` (stays exit `2`).

## 4. Metadata-Only Default Redaction & Secret/PII Firewall

- **Default:** Prints ONLY structural metadata (`file`, `row#/line`, `column/symbol`, `byte/len delta`). ZERO raw cell values, ZERO secrets, ZERO PII.
- **Opt-In `--show-sample`:** Adds masked/redacted previews while enforcing the Secret/PII Firewall (scrubs API keys, GitHub/AWS/Stripe/Slack tokens, Bearer/JWT tokens, PEM private keys, SSNs, emails, and phone numbers).

## 5. Optional 1-Line Stop-Hook Recipe

To enforce automatic Stop-hook blocking inside any repository using `.harness/verify.cmd`, add one line:

```sh
node path/to/skills/no-silent-drops/scripts/drop_check.mjs --base HEAD --repo .
```

## 6. Honest Non-Goals

- **No Intent Attribution:** Reports objective structural deltas only; never attributes model intent ("sabotage" vs. "overcaution" vs. "bug").
- **Strictly Read-Only & Offline:** Zero file mutations, zero auto-reverts, zero network egress.
- **Non-Certification:** Deterministic local audit aid only; does not certify data quality, security, or regulatory compliance.

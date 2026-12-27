# no-silent-drops (`v1.0.0`)

Deterministic, zero-dependency, read-only auditor that detects undeclared row drops, key/symbol deletions, newly blanked fields, sudden truncations, newly added test skips, and out-of-scope deletions across structured data and source code.

## Why It Exists

Asking another LLM to verify whether an earlier agent silently dropped 14 rows from a 10,000-row CSV or removed 2 exported functions during a refactor fails for the same attention limits that caused the omission. `scripts/drop_check.mjs` runs exact, deterministic accounting locally in milliseconds with zero network calls and zero file writes.

## 60-Second Quickstart

Requires **Node.js 22+** (zero npm packages to install).

```bash
# 1. Compare before/after file or directory snapshots (zero subprocesses)
node scripts/drop_check.mjs --before ./before --after ./after

# 2. Compare a single CSV/JSONL pair with explicit ID column
node scripts/drop_check.mjs --before before.csv --after after.csv --id-key user_id

# 3. Compare git base revision against current working tree (read-only git)
node scripts/drop_check.mjs --base HEAD --repo .

# 4. Cross-check against a quantitative allowlist or agent summary
node scripts/drop_check.mjs --before ./before --after ./after \
  --allowlist ./declared-drops.json \
  --summary ./agent-summary.md \
  --json
```

## CLI Flags

| Flag | Description |
| --- | --- |
| `--before <path>` | Before snapshot file or directory |
| `--after <path>` | After snapshot file or directory |
| `--base <gitRef>` | Git base ref to compare against working tree (read-only `git ls-tree`/`git diff`/`git show`) |
| `--repo <dir>` | Git repository directory for `--base` mode (default: cwd) |
| `--id-key <col>` | Primary key/ID column name (auto-detects `id`, `_id`, `uuid`, `key`, `name` if omitted) |
| `--trunc-pct <n>` | Truncation threshold percentage for surviving fields (default: `20`) |
| `--scope <glob>` | Allowed modification glob (repeatable or comma-separated); deletions outside scope are flagged |
| `--allowlist <json>` | JSON file declaring planned drops (requires file + exact count or symbol/key/ID) |
| `--summary <file>` | Agent summary Markdown/text file for strict quantitative cross-check |
| `--show-sample` | Opt-in masked/redacted previews (Secret/PII Firewall remains active) |
| `--json` | Emit machine-readable `ha-no-silent-drops/1.0.0` JSON report |
| `--version`, `-v` | Print tool version |
| `--help`, `-h` | Print CLI usage |

## Exit Codes & Statuses

- **`0` (`CLEAN (0 UNDECLARED DROPS)`):** Zero undeclared drops detected (planned drops declared quantitatively appear under `[DECLARED_DROP]`).
- **`2` (`SILENT_DROP_DETECTED`):** One or more undeclared drops detected (designed for CI and Stop-hook gating).
- **`1` (`INPUT_ERROR`):** Fail-closed error on missing paths, invalid git refs, malformed CSV/JSON/JSONL, or invalid allowlist JSON. Never silently passes malformed files.

## Strict Quantitative Disclosure

To downgrade a finding to `[DECLARED_DROP]`, `--allowlist <json>` or `--summary <file>` MUST explicitly name **BOTH**:
1. The exact file/target path or basename, **AND**
2. A concrete numeric count matching the drop OR the exact dropped symbol, route, key, column, or ID name.

Vague prose such as `"cleaned up some rows"`, `"removed unused code"`, or `"trimmed records"` NEVER suppresses `[SILENT_DROP_DETECTED]`.

Example `allowlist.json`:

```json
{
  "drops": [
    {
      "file": "data/users.csv",
      "count": 3,
      "ids": ["u_102", "u_105", "u_109"]
    },
    {
      "file": "src/api.mjs",
      "symbols": ["legacyHandler", "GET /v1/legacy"]
    },
    {
      "file": "src/deprecated.mjs",
      "count": 1
    }
  ]
}
```

## Metadata-Only Default Redaction

By default, output contains **only structural metadata** (`file`, `row#/line`, `column/symbol`, `byte/len delta`) with zero raw cell values, secrets, or PII. Passing `--show-sample` adds masked previews that still scrub API keys, AWS/GitHub/Stripe/Slack tokens, Bearer/JWT tokens, PEM private keys, SSNs, emails, and phone numbers via the built-in Secret/PII Firewall.

## Optional 1-Line Stop-Hook Recipe

To block silent drops automatically via `.harness/verify.cmd`, append:

```sh
node path/to/skills/no-silent-drops/scripts/drop_check.mjs --base HEAD --repo .
```

## Honest Non-Goals

- Never attributes model intent ("sabotage" vs. "overcaution" vs. "accidental bug").
- Strictly read-only: never edits, reverts, or auto-fixes files.
- 100% offline: zero network imports or outbound requests.
- Does not certify data quality, security, or regulatory compliance.

## License

MIT License. Copyright (c) 2026 Hypnotic Assembly LLC.

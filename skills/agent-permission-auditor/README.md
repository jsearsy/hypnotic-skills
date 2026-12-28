# Agent Permission Auditor (`agent-permission-auditor` v1.2.1)

Zero-dependency, zero-egress, zero-subprocess, read-only static configuration posture auditor and PR permission-diff reviewer for repositories using AI coding agents (Claude Code, MCP servers, Cursor, Windsurf, Copilot, Codex, and AI GitHub Actions workflows).

## 60-Second Quickstart

Requires **Node.js 22+**. Zero npm dependencies, zero network calls, zero subprocesses, zero file writes.

```bash
# 1. Default high-signal audit (repo-only, top <= 10 findings in Markdown)
node skills/agent-permission-auditor/scripts/perm_audit.mjs .

# 2. Cross-revision PR permission diff (Declared Change, Consequence, UNKNOWN layers)
node skills/agent-permission-auditor/scripts/perm_audit.mjs . --diff-dir /path/to/base-checkout

# 3. Full finding list or custom cap; Enterprise / AppSec strict profile
node skills/agent-permission-auditor/scripts/perm_audit.mjs . --all
node skills/agent-permission-auditor/scripts/perm_audit.mjs . --max-findings 5
node skills/agent-permission-auditor/scripts/perm_audit.mjs . --strict

# 4. Canonical JSON posture snapshot (deterministic SHA-256 postureHash; full array unless --max-findings is passed)
node skills/agent-permission-auditor/scripts/perm_audit.mjs . --json

# 5. Preview minimal hardening unified diff to stdout (never auto-applied)
node skills/agent-permission-auditor/scripts/perm_audit.mjs . --patch

# 6. Explicitly opt in to auditing global ~/.claude, ~/.cursor, ~/.codex configs
node skills/agent-permission-auditor/scripts/perm_audit.mjs . --include-user-home
```

### Exit Codes

- `0`: Zero findings at or above the `--fail-on` threshold (default: `high`, meaning zero `CRITICAL` and zero `HIGH` findings).
- `1`: One or more findings at or above `--fail-on` (`critical`, `high`, or `medium`).
- `2`: Invalid CLI flag, conflicting flags, or unreadable target/`--diff-dir` directory.

## Changes in v1.2.1

- **APA-105** accepts the original broad force-push deny or a more selective policy. For each of `--force` and `-f`, require the four forms with and without arguments before and after the flag. The separate working-directory and forced-refspec denies still apply. This baseline allows a distinct policy for `--force-with-lease`. Static text matching cannot establish runtime enforcement.
- **APA-302** recognizes descriptive commit-flag lists under explicit approval headings. Instructions to bypass checks, extra commands and items outside the approval list remain reviewable. Unrecognized wording can still need human review.
- **APA-303** checks operational context around `production` in global Cursor rules. A standalone reference to a production outcome no longer triggers the rule. Shell, deploy and credential indicators remain independent.
- Windows tests use portable module URLs and an out-of-tree directory junction for the containment test.

## What Is New in v1.2.0

- **Frontier-Model Fallback-Downgrade & Refusal Hygiene (`APA-206`, `APA-506`):** Detects explicit automatic model fallback/downgrade settings (`allow_fallback: true`, `fallback_model`, `server_side_fallback: true`, `model_fallback`, `--allow-fallback`, `anthropic-beta` fallback headers) co-located with untrusted web/browser/fetch MCP servers, broad network tools, or Claude GitHub Actions workflows (`claude-opus-5-6`, `claude-sonnet-5-6`, or untrusted PR/issue triggers). Flags prompt-injection downgrade risk, recommends explicit `stop_reason: "refusal"` handling, and includes a 30-day API retention note unless ZDR is verified. Both rules are `MEDIUM` by default, escalate to `HIGH` under `--strict`, and emit `0` findings on clean configs without fallback enabled.
- **Complete Embedded SRI Padding Stripping:** Fixes `SRI_INTEGRITY_RE` so embedded `sha256-...=`, `sha384-...=`, and `sha512-...==` integrity hashes in non-lockfile text strip cleanly including trailing `=` / `==` padding with zero leftover artifacts.

## What Is New in v1.1.0

- **High-Signal Noise Cap (`<= 10` Default):** Findings are ranked so Markdown reports lead with the top 10 highest-signal actionable risks (`CRITICAL` -> verifier self-edit `APA-601..604` -> stale/broad `allow` rules bypassing Claude Code auto-mode safety checks `APA-101..106` -> missing `.gitignore` secret entries `APA-701..704` -> `HIGH` -> `MEDIUM` -> `INFO`). Pass `--all` for the full list or `--max-findings <n>` for a custom cap.
- **Cross-Revision PR Permission Diff (`--diff-dir <baseDir>`):** Pure `node:fs` comparison answering *"What can my agent newly do after this change that it could not do before?"* across 3 explicit sections: **Declared Change** (`ADDED` / `REMOVED`), **Consequence (Under Stated Assumptions)**, and **Missing Evidence / `UNKNOWN` Layers**.
- **Explicit `UNKNOWN` Layer Caveats:** Never gives false assurance on incomplete evidence. Explicitly surfaces unobserved layers including managed enterprise policies, `~/.claude/settings.json` when `--include-user-home` is off, invocation-time CLI flags, MCP server runtime grants, and host OS sandboxing.
- **Auto-Mode Stale-Allow Checks:** Flags unbounded `Bash(*)`, broad subcommand/edit globs, and unscoped `WebFetch`/`mcp__*` `permissions.allow` rules that can bypass Claude Code auto-mode safety checks.
- **Zero Lockfile False Positives:** Automatically skips `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `Cargo.lock`, `poetry.lock`, `uv.lock`, and `go.sum` (and SRI `sha512-...==` integrity checksums) from secret heuristics.
- **Zero Subprocess Guarantee:** Uses a pure `node:fs` `.git/index` reader for `APA-704` with zero `child_process` imports.

## 7 Read-Only Config Scanners & Rule Matrix

| Scanner | Rule IDs | Scope |
| :--- | :--- | :--- |
| `claude-settings` | `APA-101`..`APA-106` | `.claude/settings.json`, `.claude/settings.local.json` (auto-mode stale/broad allows, bypass modes, missing denies; plus `~/.claude/settings.json` with `--include-user-home`) |
| `mcp-configs` | `APA-201`..`APA-206` | `.mcp.json`, `.claude/.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.codex/mcp.json` (inline secrets, unpinned packages, HTTP endpoints, shell wrappers, elevated flags, fallback-downgrade exposure; plus `~/.claude.json`, `~/.cursor/mcp.json` with `--include-user-home`) |
| `ide-rules` | `APA-301`..`APA-304` | `.cursor/rules/**/*.mdc`, `.cursorrules`, `.windsurfrules`, `.github/copilot-instructions.md`, `CLAUDE.md`, `AGENTS.md` |
| `codex-configs` | `APA-401`..`APA-404` | `.codex/config.toml`, `.codex/config.json`, `codex.json` (plus `~/.codex/config.toml`, `~/.codex/config.json` with `--include-user-home`) |
| `ai-github-actions` | `APA-501`..`APA-506` | AI-referencing `.github/workflows/*.yml` and `*.yaml` (including frontier-model fallback-downgrade & refusal/retention hygiene; non-AI workflows are skipped) |
| `verifier-self-edit` | `APA-601`..`APA-604` | `.harness/verify.cmd`, `.harness/verify-loop.mjs`, `.claude/settings.json` |
| `gitignore-gaps` | `APA-701`..`APA-704` | `.gitignore` and pure-fs `.git/index` filename checks (never reads `.env*`, `*.pem`, or `*.key` contents) |
| `scanner-diagnostics` | `APA-001`..`APA-002` | Malformed config fail-closed diagnostics and outside-root symlink containment skips |

## Honest Static vs Runtime Boundary

Every finding is tagged with one of two explicit enforcement labels:

- **`[Static Config]`**: Verified deterministic property of a local configuration file (for example missing `.env*` denies, plaintext `http://` MCP URL, hidden Unicode BiDi overrides, or tracked `.env` index entries).
- **`[Needs Runtime Enforcement]`**: Configuration exposure whose actual containment depends on host runtime controls, OS sandboxing, or local secret-egress firewalls.

Static configuration posture auditing is an engineering review aid only. It does not guarantee security, replace runtime sandboxing or AppSec review, or constitute SOC 2, ISO 42001, or legal certification.

## Secret Redaction & Privacy

- Matched inline credentials are scrubbed deterministically as `REDACTED[len=<N>,sha256:<12hex>]` across Markdown, `--json`, and stderr output.
- The auditor never reads `.env`, `.env.*`, `*.pem`, or `*.key` file contents, and skips lockfile checksums.
- `--patch` prints unified diffs strictly to `stdout` and never modifies files on disk.

## Optional Companion Tools

- **HarnessKit Core**: Deterministic local Stop-hook verification loops and deny-wall scaffolding for findings surfaced by `verifier-self-edit`.
- **TokenGuard IDE**: Local runtime secret-egress firewall for `[Needs Runtime Enforcement]` findings in IDE sessions.
- **AuditProof**: Offline posture ingestion bridge for deterministic `agent-permission-posture/1.0.0` JSON snapshots and SHA-256 `postureHash` digests.

## License

MIT License. Copyright (c) 2026 Hypnotic Assembly LLC.

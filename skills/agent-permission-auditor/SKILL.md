---
name: agent-permission-auditor
description: "Read-only static configuration posture auditor and PR permission-diff reviewer for AI coding agents: audits Claude settings, auto-mode stale allows, MCP configs, Cursor/IDE rules, Codex configs, AI GitHub Actions, verifier self-edit exposure, and .gitignore gaps locally with zero egress."
version: 1.2.1
---

# Agent Permission Auditor (`agent-permission-auditor` v1.2.1)

Use this skill when reviewing or hardening AI coding agent configs (`.claude/settings.json`, `.mcp.json`, `.cursor/rules/*.mdc`, `.codex/config.toml`, AI `.github/workflows/*.yml`, `.harness/verify.cmd`, `.gitignore`) or reviewing PR permission diffs.

## 1. Execution Protocol (Read-Only, Zero-Subprocess, Repo-Only Default)

Run the bundled zero-dependency Node 22+ CLI (`scripts/perm_audit.mjs`). Never make network calls, spawn subprocesses, or modify target files. Lockfiles (`package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `Cargo.lock`, `poetry.lock`, `uv.lock`, `go.sum`) are skipped automatically to prevent SHA-512 false positives.

```bash
# Default high-signal audit (repo-only, top <= 10 findings in Markdown)
node <skill-dir>/scripts/perm_audit.mjs [targetDir]

# Cross-revision PR permission diff (Declared Change, Consequence, UNKNOWN layers)
node <skill-dir>/scripts/perm_audit.mjs [targetDir] --diff-dir <baseDir>

# Full list, custom cap, strict profile, canonical JSON, or stdout-only patch
node <skill-dir>/scripts/perm_audit.mjs [targetDir] --all
node <skill-dir>/scripts/perm_audit.mjs [targetDir] --max-findings 5
node <skill-dir>/scripts/perm_audit.mjs [targetDir] --strict --fail-on high
node <skill-dir>/scripts/perm_audit.mjs [targetDir] --json
node <skill-dir>/scripts/perm_audit.mjs [targetDir] --patch
```

### Opt-In Global Config Rule (`--include-user-home`)
- NEVER pass `--include-user-home` silently or by default.
- Audit `~/.claude`, `~/.cursor`, and `~/.codex` ONLY after explicit operator request.

## 2. How to Present Findings & Diffs

1. Lead with the top `<= 10` highest-signal risks (`CRITICAL` -> verifier self-edit `APA-601..604` -> stale/broad `allow` rules bypassing Claude Code auto-mode safety checks `APA-101..106` -> `.gitignore` secret gaps `APA-701..704` -> `HIGH` -> `MEDIUM` including frontier fallback-downgrade & refusal hygiene `APA-206`/`APA-506` -> `INFO`). Note `--all` when truncated.
2. Preserve every rule ID (`APA-001`..`APA-704`), `file:line`, `postureHash` (SHA-256), and enforcement label:
   - `[Static Config]` - Verified static property of a local config file.
   - `[Needs Runtime Enforcement]` - Containment depends on runtime sandboxing, OS isolation, or egress controls.
3. For `--diff-dir` PR reviews, always present all 3 sections: **Declared Change** (`ADDED` / `REMOVED`), **Consequence (Under Stated Assumptions)**, and **Missing Evidence / `UNKNOWN` Layers** (managed enterprise policies, unobserved `$HOME` configs, CLI flags, MCP runtime grants, host OS sandbox). NEVER give false assurance on incomplete evidence.

## 3. Mandatory Human Approval Gate Before Any Edit

- Run `--patch` to preview a unified diff for `.claude/settings.json` and `.gitignore` to stdout only.
- **NEVER auto-apply `--patch` output or edit files without showing the exact unified diff and receiving explicit operator approval.**
- After approved edits, re-run `perm_audit.mjs` to confirm updated posture and `postureHash`.

## 4. Safety, Secret Redaction & Honest Claim Guardrails

- **Zero Raw Secret Echoing:** NEVER print raw secrets, keys, tokens, or JWTs. Use `REDACTED[len=<N>,sha256:<12hex>]`. NEVER read `.env`, `.env.*`, `*.pem`, or `*.key` contents.
- **No Overclaims:** State only falsifiable static results and explicit `UNKNOWN` caveats. NEVER claim full security, breach elimination, or SOC 2, ISO 42001, HIPAA, or legal certification.
- **No Promotional Banners:** Never add marketing pitches, pricing banners, or upsell footers.

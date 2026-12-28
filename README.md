# Hypnotic Assembly Verification Skills

**Read-only, zero-egress Agent Skills that help agents and humans determine whether something is actually true.**

Zero hooks. Zero npm dependencies. Zero telemetry. Every skill stays under 4 KB of context (`<= 4,096` bytes) so it adds negligible prompt overhead until triggered.

## Install in 10 Seconds

### Option 1: Install via `skills.sh` (Claude Code, Cursor, Codex, Antigravity, OpenCode)

```bash
# Install all five verification skills
npx skills add jsearsy/hypnotic-skills

# Or install a single skill
npx skills add jsearsy/hypnotic-skills --skill no-silent-drops
npx skills add jsearsy/hypnotic-skills --skill agent-permission-auditor
npx skills add jsearsy/hypnotic-skills --skill teach-me-anything
npx skills add jsearsy/hypnotic-skills --skill falsify-first
npx skills add jsearsy/hypnotic-skills --skill blind-architecture-review
```

### Option 2: Install as a Claude Code Plugin Marketplace

```text
/plugin marketplace add jsearsy/hypnotic-skills
/plugin install hypnotic-skills@hypnotic-skills
```

### Option 3: Run Standalone Locally (Node.js 22+, Zero Install)

```bash
git clone https://github.com/jsearsy/hypnotic-skills.git
cd hypnotic-skills
node --test skills/*/test/*.test.mjs
```

---

## Included Skills

| Skill | Version | What Question It Answers | Bundled Script? |
| :--- | :---: | :--- | :--- |
| **[`no-silent-drops`](./skills/no-silent-drops/README.md)** | `1.0.0` | *"Did my coding or data agent silently drop rows, delete exports/routes, add `test.skip`, or narrow my scope without telling me?"* | Yes: [`drop_check.mjs`](./skills/no-silent-drops/scripts/drop_check.mjs) (Node 22+, `0` deps) |
| **[`agent-permission-auditor`](./skills/agent-permission-auditor/README.md)** | `1.2.1` | *"What does this agent config or PR permission diff actually allow, where are the stale auto-mode allows or verifier self-edit gaps, and what layers remain `UNKNOWN`?"* | Yes: [`perm_audit.mjs`](./skills/agent-permission-auditor/scripts/perm_audit.mjs) (Node 22+, `0` deps) |
| **[`teach-me-anything`](./skills/teach-me-anything/README.md)** | `1.1.1` | *"Do I actually understand this PR diff, codebase, or failure before I approve or change it?"* | Optional: [`profile_ops.mjs`](./skills/teach-me-anything/scripts/profile_ops.mjs) (ephemeral by default) |
| **[`falsify-first`](./skills/falsify-first/README.md)** | `1.0.0` | *"Is this code, PR, CLI, or README claim actually true when we try to break it with a minimal reproducible counterexample?"* | No (pure `SKILL.md` + playbook) |
| [blind-architecture-review](./skills/blind-architecture-review/README.md) | `1.0.0` | Can independent reviewers reproduce or overturn our architectural findings? | Optional [panel.mjs](./skills/blind-architecture-review/scripts/panel.mjs) for assignments and scoring |

---

## Why These Five Skills Exist

1. **[`no-silent-drops`](./skills/no-silent-drops/SKILL.md):** Asking an LLM to check whether it quietly dropped 14 rows from a 10,000-row CSV or removed an exported function fails for the same context reasons the omission happened. `drop_check.mjs` runs exact, read-only structural accounting across `CSV`, `TSV`, `JSON`, `JSONL`, `NDJSON`, and `JS/TS/Python/Go/Rust` code, enforces strict quantitative disclosure (vague prose like *"cleaned up some rows"* stays exit `2`), prints metadata-only output by default, and includes an optional 1-line `.harness/verify.cmd` Stop-hook recipe.
2. **[`agent-permission-auditor`](./skills/agent-permission-auditor/SKILL.md):** Static posture and cross-revision PR permission-diff reviewer across `.claude/settings.json`, `.mcp.json`, `.cursor/rules/*.mdc`, `.codex/config.toml`, AI GitHub Actions workflows, `.harness/verify.cmd`, and `.gitignore`. Pure filesystem scanning (zero subprocesses), lockfile SHA-512 immunity, stale auto-mode allow detection, fallback-downgrade checks, top-10 high-signal cap, and explicit `UNKNOWN` layers so static checks never give false runtime assurance.
3. **[`teach-me-anything`](./skills/teach-me-anything/SKILL.md):** Ephemeral-by-default developer tutor anchored on *"Understand This Change / Codebase"*. Uses prediction-first diagnostics, minimum relevant `path:line` traces (`[Verified in Code]` vs. `[Inferred Intent]`), 3-to-5-node Mastery Maps, transfer checks on unseen edge cases, and strictly opt-in (`--confirm`) local spaced repetition.
4. **[`falsify-first`](./skills/falsify-first/SKILL.md):** Low-ego verification playbook for code, PRs, CLIs, and READMEs. Pre-declares what would disprove a claim, requires a valid in-scope counterexample (separating broken setups as `[Unproven / Unknown]` -> `HOLD`), checks probe sensitivity before awarding `[Survived Disproof]`, and returns minimal regression examples plus narrowed claim rescues.
5. [Blind architecture review](./skills/blind-architecture-review/SKILL.md) freezes the initial assessment, creates isolated assignments, scores the evidence and revisits disputed claims. The local helper never dispatches reviewers. Authorized model calls are handled by the host.

---

## Companion Open-Source Tools from Hypnotic Assembly

- **[HarnessKit](https://github.com/jsearsy/harnesskit):** Zero-copy Claude Code Stop-hook verification loop, comment-preserving deny walls, and dependency graph validator.
- **[Context & Prompt-Cache Architect](https://github.com/jsearsy/context-cache-architect):** Read-only Instruction & Context Modularization (ICM) and prompt-cache TTL/compaction advisor.

## Policies & License

- [MIT License](./LICENSE)
- [Privacy Policy](./PRIVACY.md)
- [Terms of Use](./TERMS.md)
- [Support](./SUPPORT.md)

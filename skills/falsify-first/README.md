# Falsify First (`falsify-first`)

Standalone, zero-script Agent Skill for low-ego falsification of **code changes, PR diffs, CLI behavior, and README/documentation claims** before merge or release.

## What It Does

Instead of defending freshly written code or producing vague critique theater, `falsify-first` drives a reviewer toward one concrete question:

> *"What is the fastest, cheapest reproducible counterexample that disproves this code, PR, or README claim before a merge or release?"*

Core rules in [SKILL.md](SKILL.md):
- **Fresh-Context & Authorship Disclosure:** Prefers an independent reviewer and prints `[Same-Thread Author Bias Risk]` if run in the authoring session.
- **Sunk-Cost Zeroing:** Lines written, time spent, and existing test counts earn `0` credit.
- **Safety & Containment Gate:** Defaults to static inspection; requires both explicit user authorization and verified host containment before executing untrusted target code.
- **Strict Claim Ladder:** Separates `[Falsified]`, `[Unproven / Unknown]`, and earned `[Survived Disproof]` (requiring a visible pre-run falsification condition and confirmed probe sensitivity).
- **Separate Evidence from Action:** Emits `NO DISPROOF FOUND (WITHIN TESTED LIMITS)`, `SHRINK & RETEST`, `HOLD` (mandatory when all decisive checks are blocked), or `KILL` (named premise/approach only).
- **7-Part Output Structure:** Consistent, reproducible review output with zero filler.

See [references/falsification-playbook.md](references/falsification-playbook.md) for three worked examples (timestamp contract, README/harness command check, silent deletion and scope-shrinkage check), regression/attribution/rescue patterns, restraint rules, and optional composable handoffs.

## Usage

Invoke the skill in any Agent Skills-compatible client with plain prompts such as:
- *"Try to break this PR before I merge it."*
- *"Is this README claim true?"*
- *"Disprove this PR or README."*

For best signal, invoke in a fresh session and provide the intended behavior, supported environment, and pinned commit/revision without hinting at the conclusion you want.

## Honest Non-Goals (v1.0.0)

- **Code, PRs, CLI, and README claims only:** Strategy memos, PRDs, and business ideas are intentionally out of scope in v1.0.0.
- **Zero helper scripts:** Ships pure `SKILL.md` + `references/falsification-playbook.md` with zero runtime dependencies. Checking report formatting cannot verify factual truth.
- **No vanity scores or `SHIP` verdicts:** Never outputs a `0-100` score, never issues `SHIP`, and never certifies an artifact as secure or production-ready.
- **Host-dependent isolation:** This skill never requests edits to target files; actual execution sandboxing depends on an approved host environment capable of enforcing containment.

## License

MIT License. See [LICENSE](LICENSE).

# Blind architecture review

Use this skill when you want an independent challenge to a whole-system assessment. The [workflow](SKILL.md) covers the initial review, a common brief, blind assignments, predictions, evidence-based second passes and a revised decision log. The [panel protocol](references/panel.md) contains the artifact templates and six scoring criteria.

## Example request

> Review the repository at its current revision. Freeze your findings privately. Prepare three independent high-reasoning reviews of correctness, recovery and maintainability. Give everyone one common crash case and a different second case. Use only approved local evidence. Keep each first response separate. Score the final returns before revealing model identities, then reassess every original claim and every objection. Do not edit the application.

## Optional local helper

Requires Node 22+ with no additional packages. From this directory:

```sh
node scripts/panel.mjs assign examples/plan.json A
node scripts/panel.mjs assign examples/plan.json B
node scripts/panel.mjs score examples/plan.json examples/cards.json
node --test test/panel.test.mjs
```

1. Prepare a neutral brief and immutable evidence snapshot. Use [plan.json](examples/plan.json) for the exact fields. Assign an opaque snapshot ID and unique reviewer IDs. IDs use ASCII letters, digits, dots, dashes and underscores, starting with a letter or digit, up to 80 characters. Give every slot a lens, cross-check and case IDs. Include at least two distinct cases per slot, with one shared calibration case and one specialist exercise. Snapshot IDs beginning with template- are reserved for drafts and fail both assignment and scoring. Keep prompts, predictions, answers, model names and keys out of this roster.
2. Generate each assignment separately. Retain the printed SHA-256 of the parsed plan serialized with JSON.stringify. Preserve property order. Pair the assignment with the [common brief](examples/brief.md) only. Send the [evidence](examples/evidence.md) after freezing predictions. The coordinator binds the roster to actual evidence hashes in the private ledger. A plan hash detects accidental changes, not deliberate rewriting.
3. Record final reviews using [cards.json](examples/cards.json). Include the original planHash, stage final and six marks per slot. Each mark pairs an integer from 0 through 2 with a short rationale. Text fields are single lines up to 300 characters. Omit pending reviewers. Never score predictions as completed work.
4. Score prints slot IDs, totals out of 12 and pending count. The sample returns 10 for A and null for B. Exit 0 indicates a generated assignment or complete scoring, 2 indicates missing cards and 1 means invalid input. The helper cannot determine whether evidence is true, sanitized, independent or sufficient. Apply the protocol before unblinding.

## Privacy

Use regular local UTF-8 JSON files up to 1 MB in a trusted, unsynced directory. Do not use remote mounts. The helper reads the supplied files and prints to stdout or stderr. It does not scan the project, dispatch tasks, invoke subprocesses, call a service or write files. Assignment output includes the supplied lens, cross-check and case IDs. Inspect it for sensitive information. The host agent separately controls file creation, context sharing, provider calls and retention. Use packet-only mode when sharing is unavailable or unauthorized.

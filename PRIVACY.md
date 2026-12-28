# Privacy Policy

**Hypnotic Assembly Verification Skills (`hypnotic-skills`)** is a collection of open-source Agent Skills with local, zero-egress, zero-dependency Node.js 22+ CLI helpers.

- **No Data Collection:** None of the bundled helper scripts collect, log, or transmit telemetry, analytics, source code, diffs, datasets, or personal information to Hypnotic Assembly LLC or any third party.
- **Zero Outbound Network Calls:** All bundled scripts (`drop_check.mjs`, `perm_audit.mjs`, `profile_ops.mjs`, `panel.mjs`) operate strictly locally with zero network imports and zero external HTTP requests.
- **Read-Only Defaults:** `no-silent-drops`, `agent-permission-auditor`, and `falsify-first` are strictly read-only. `teach-me-anything` runs ephemerally in memory by default and only writes a local, gitignored (`0600`) topic-level profile when the user explicitly opts in with `--confirm`.
- **Secret & PII Redaction:** Where supported, built-in redaction rules mask credentials, API keys, tokens, emails, phone numbers, and SSNs in default diagnostic output and refuse to read `.env*`, `*.pem`, or `*.key` files.

## Independent review panels

The local panel helper prints user-supplied assignment text. Use sanitized inputs. It does not call providers or write files. The host can create requested reports or dispatch authorized reviewers separately. Model providers and shared workspaces have their own data handling rules. Use packet-only mode when external sharing is inappropriate.

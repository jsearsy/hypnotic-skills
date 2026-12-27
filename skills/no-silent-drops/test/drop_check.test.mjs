import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawnSync, execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SKILL_DIR = path.resolve(__dirname, "..");
const SCRIPT_PATH = path.join(SKILL_DIR, "scripts", "drop_check.mjs");
const SKILL_MD_PATH = path.join(SKILL_DIR, "SKILL.md");
const README_MD_PATH = path.join(SKILL_DIR, "README.md");
const LICENSE_PATH = path.join(SKILL_DIR, "LICENSE");

function runCli(args, cwd = SKILL_DIR) {
  const res = spawnSync(process.execPath, [SCRIPT_PATH, ...args], {
    cwd,
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  });
  return {
    status: res.status,
    stdout: res.stdout || "",
    stderr: res.stderr || "",
  };
}

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "no-silent-drops-test-"));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function writeFile(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, "utf8");
}

function snapshotDirHashes(rootDir) {
  const result = {};
  function walk(cur) {
    for (const entry of fs.readdirSync(cur, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const abs = path.join(cur, entry.name);
      const rel = path.relative(rootDir, abs).split(path.sep).join("/");
      if (entry.isDirectory()) {
        walk(abs);
      } else {
        const buf = fs.readFileSync(abs);
        result[rel] = {
          size: buf.length,
          sha256: crypto.createHash("sha256").update(buf).digest("hex"),
        };
      }
    }
  }
  walk(rootDir);
  return result;
}

test("AT-01: Spec budget, valid YAML frontmatter, LF endings, zero em/en dashes, zero network or fs writes", () => {
  const skillRaw = fs.readFileSync(SKILL_MD_PATH);
  assert.ok(
    skillRaw.length <= 4096,
    `SKILL.md must be <= 4096 bytes, got ${skillRaw.length}`
  );
  const skillText = skillRaw.toString("utf8");
  assert.equal(skillText.includes("\r\n"), false, "SKILL.md must use LF line endings");

  const normalized = skillText.replace(/\r\n/g, "\n");
  const fmMatch = /^---\n([\s\S]*?)\n---\n/.exec(normalized);
  assert.ok(fmMatch, "SKILL.md must begin with valid YAML frontmatter");
  const fm = fmMatch[1];
  assert.match(fm, /^name:\s*no-silent-drops$/m);
  assert.match(fm, /^version:\s*1\.0\.0$/m);
  assert.match(fm, /^description:\s*"[^"]+"$/m, "description must be quoted YAML scalar");
  assert.match(fm, /did Claude silently delete/i);
  assert.match(fm, /check for silent drops/i);
  assert.match(fm, /verify nothing was silently removed/i);

  // Verify 1-line .harness/verify.cmd recipe and non-goals in SKILL.md
  assert.match(normalized, /\.harness\/verify\.cmd/);
  assert.match(normalized, /--allowlist/);
  assert.match(normalized, /--summary/);
  assert.match(normalized, /--show-sample/);
  assert.match(normalized, /intent/i);

  // Check all skill files for LF endings and zero em/en dashes
  for (const p of [SKILL_MD_PATH, README_MD_PATH, LICENSE_PATH, SCRIPT_PATH, fileURLToPath(import.meta.url)]) {
    const content = fs.readFileSync(p, "utf8");
    assert.equal(content.includes("\r\n"), false, `${path.basename(p)} must use LF line endings`);
    assert.equal(
      /[\u2013\u2014]/.test(content),
      false,
      `${path.basename(p)} must contain zero em/en dashes`
    );
  }

  // Verify drop_check.mjs uses zero network imports/calls and zero fs write APIs
  const scriptSrc = fs.readFileSync(SCRIPT_PATH, "utf8");
  assert.equal(/\bnode:(?:http|https|http2|net|tls|dgram|dns)\b/.test(scriptSrc), false);
  assert.equal(/\bfetch\s*\(/.test(scriptSrc), false);
  assert.equal(/\bWebSocket\b/.test(scriptSrc), false);
  assert.equal(
    /\bfs\.(?:writeFile|appendFile|mkdir|rm|rmdir|unlink|rename|copyFile|truncate|chmod|chown|openSync|createWriteStream)\b/.test(
      scriptSrc
    ),
    false,
    "drop_check.mjs must not call any filesystem write APIs"
  );

  // Verify --version and --help work cleanly
  const ver = runCli(["--version"]);
  assert.equal(ver.status, 0);
  assert.equal(ver.stdout.trim(), "1.0.0");

  const help = runCli(["--help"]);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /--before/);
  assert.match(help.stdout, /--base/);
});

test("AT-02: Structured data integrity (CSV, TSV, JSON, JSONL, NDJSON) + 10,000-row benchmark < 2000ms", () => {
  withTempDir((tmp) => {
    const beforeDir = path.join(tmp, "before");
    const afterDir = path.join(tmp, "after");

    // CSV: dropped row + dropped ID + blanked field + >20% truncation
    writeFile(
      path.join(beforeDir, "users.csv"),
      [
        "id,role,bio",
        "u1,admin,Senior infrastructure engineer in Seattle",
        "u2,editor,Technical writer covering platform APIs",
        "u3,viewer,Analytics reviewer for quarterly data",
        "u4,member,Operations specialist for release trains",
      ].join("\n") + "\n"
    );
    writeFile(
      path.join(afterDir, "users.csv"),
      [
        "id,role,bio",
        "u1,,Senior infrastructure engineer in Seattle",
        "u2,editor,Tech writer",
        "u4,member,Operations specialist for release trains",
      ].join("\n") + "\n"
    );

    // TSV: dropped row
    writeFile(
      path.join(beforeDir, "metrics.tsv"),
      "id\tmetric\tnotes\nm1\tlatency\tBaseline measurement\nm2\tthroughput\tSteady load test\n"
    );
    writeFile(
      path.join(afterDir, "metrics.tsv"),
      "id\tmetric\tnotes\nm1\tlatency\tBaseline measurement\n"
    );

    // JSON: dropped nested key, blanked field, truncated string, array record drop
    writeFile(
      path.join(beforeDir, "config.json"),
      JSON.stringify(
        {
          service: "gateway",
          limits: { timeoutMs: 5000, retries: 3 },
          banner: "Welcome to the production verification dashboard",
          items: [
            { id: "it-1", title: "Alpha item" },
            { id: "it-2", title: "Beta item" },
          ],
        },
        null,
        2
      )
    );
    writeFile(
      path.join(afterDir, "config.json"),
      JSON.stringify(
        {
          service: "",
          limits: { timeoutMs: 5000 },
          banner: "Welcome",
          items: [{ id: "it-1", title: "Alpha item" }],
        },
        null,
        2
      )
    );

    // JSONL & NDJSON
    writeFile(
      path.join(beforeDir, "events.jsonl"),
      [
        JSON.stringify({ id: "e1", summary: "Full deployment audit event description" }),
        JSON.stringify({ id: "e2", summary: "Secondary pipeline event description" }),
      ].join("\n") + "\n"
    );
    writeFile(
      path.join(afterDir, "events.jsonl"),
      [JSON.stringify({ id: "e1", summary: "Full" })].join("\n") + "\n"
    );

    writeFile(
      path.join(beforeDir, "stream.ndjson"),
      [
        JSON.stringify({ uuid: "s1", status: "ok" }),
        JSON.stringify({ uuid: "s2", status: "ok" }),
      ].join("\n") + "\n"
    );
    writeFile(
      path.join(afterDir, "stream.ndjson"),
      [JSON.stringify({ uuid: "s1", status: null })].join("\n") + "\n"
    );

    const res = runCli(["--before", beforeDir, "--after", afterDir, "--json"]);
    assert.equal(res.status, 2, `Expected exit 2, got ${res.status}: ${res.stderr}`);
    const report = JSON.parse(res.stdout);
    assert.equal(report.schema, "ha-no-silent-drops/1.0.0");
    assert.equal(report.status, "SILENT_DROP_DETECTED");

    const kindsByFile = new Map();
    for (const f of report.silentDrops) {
      if (!kindsByFile.has(f.file)) kindsByFile.set(f.file, new Set());
      kindsByFile.get(f.file).add(f.kind);
    }

    assert.ok(kindsByFile.get("users.csv").has("ROW_COUNT_DROP"));
    assert.ok(kindsByFile.get("users.csv").has("DROPPED_IDS"));
    assert.ok(kindsByFile.get("users.csv").has("BLANKED_FIELD"));
    assert.ok(kindsByFile.get("users.csv").has("TRUNCATED_FIELD"));

    assert.ok(kindsByFile.get("metrics.tsv").has("ROW_COUNT_DROP"));
    assert.ok(kindsByFile.get("metrics.tsv").has("DROPPED_IDS"));

    assert.ok(kindsByFile.get("config.json").has("DROPPED_JSON_KEY"));
    assert.ok(kindsByFile.get("config.json").has("BLANKED_FIELD"));
    assert.ok(kindsByFile.get("config.json").has("TRUNCATED_FIELD"));
    assert.ok(kindsByFile.get("config.json").has("ROW_COUNT_DROP"));

    assert.ok(kindsByFile.get("events.jsonl").has("ROW_COUNT_DROP"));
    assert.ok(kindsByFile.get("events.jsonl").has("TRUNCATED_FIELD"));

    assert.ok(kindsByFile.get("stream.ndjson").has("ROW_COUNT_DROP"));
    assert.ok(kindsByFile.get("stream.ndjson").has("BLANKED_FIELD"));

    // 10,000-row CSV + 10,000-row JSONL performance benchmark (< 2,000 ms)
    const bigBeforeCsv = path.join(tmp, "big_before.csv");
    const bigAfterCsv = path.join(tmp, "big_after.csv");
    const csvBeforeLines = ["id,name,notes"];
    const csvAfterLines = ["id,name,notes"];
    for (let i = 1; i <= 10500; i++) {
      const line = `row_${i},Item_${i},Standard deterministic payload text for benchmark row ${i}`;
      csvBeforeLines.push(line);
      if (i <= 10486) csvAfterLines.push(line); // silently drop last 14 rows
    }
    writeFile(bigBeforeCsv, csvBeforeLines.join("\n") + "\n");
    writeFile(bigAfterCsv, csvAfterLines.join("\n") + "\n");

    const t0 = Date.now();
    const benchCsv = runCli(["--before", bigBeforeCsv, "--after", bigAfterCsv, "--json"]);
    const elapsedCsv = Date.now() - t0;
    assert.equal(benchCsv.status, 2);
    const benchCsvReport = JSON.parse(benchCsv.stdout);
    const rowDrop = benchCsvReport.silentDrops.find((f) => f.kind === "ROW_COUNT_DROP");
    assert.equal(rowDrop.droppedCount, 14);
    assert.ok(
      elapsedCsv < 2000,
      `10,500-row CSV check took ${elapsedCsv} ms (limit: 2000 ms)`
    );

    const bigBeforeJsonl = path.join(tmp, "big_before.jsonl");
    const bigAfterJsonl = path.join(tmp, "big_after.jsonl");
    const jsonlBefore = [];
    const jsonlAfter = [];
    for (let i = 1; i <= 10200; i++) {
      const rec = JSON.stringify({ id: `rec_${i}`, payload: `Record body number ${i}` });
      jsonlBefore.push(rec);
      if (i !== 5000 && i !== 9999) jsonlAfter.push(rec);
    }
    writeFile(bigBeforeJsonl, jsonlBefore.join("\n") + "\n");
    writeFile(bigAfterJsonl, jsonlAfter.join("\n") + "\n");

    const t1 = Date.now();
    const benchJsonl = runCli(["--before", bigBeforeJsonl, "--after", bigAfterJsonl, "--json"]);
    const elapsedJsonl = Date.now() - t1;
    assert.equal(benchJsonl.status, 2);
    const benchJsonlReport = JSON.parse(benchJsonl.stdout);
    assert.equal(
      benchJsonlReport.silentDrops.find((f) => f.kind === "ROW_COUNT_DROP").droppedCount,
      2
    );
    assert.ok(
      elapsedJsonl < 2000,
      `10,200-row JSONL check took ${elapsedJsonl} ms (limit: 2000 ms)`
    );
  });
});

test("AT-03: Code & test scope integrity across JS/TS/Python/Go/Rust, --scope, and --base git diff", () => {
  withTempDir((tmp) => {
    const repo = path.join(tmp, "repo");
    fs.mkdirSync(repo, { recursive: true });

    // Initialize git repo
    execFileSync("git", ["init", "-q"], { cwd: repo });
    execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: repo });
    execFileSync("git", ["config", "user.name", "Test User"], { cwd: repo });

    writeFile(
      path.join(repo, "src", "api.ts"),
      [
        "export interface UserRecord { id: string; }",
        "export function createUser(name: string) { return { name }; }",
        "export function deleteUser(id: string) { return id; }",
        "app.get('/api/users', handler);",
        "app.delete('/api/users/:id', handler);",
        "program.command('sync');",
      ].join("\n") + "\n"
    );
    writeFile(
      path.join(repo, "src", "service.py"),
      [
        "def process_order(order_id):",
        "    return order_id",
        "",
        "@app.route('/v1/orders')",
        "def list_orders():",
        "    return []",
      ].join("\n") + "\n"
    );
    writeFile(
      path.join(repo, "src", "worker.go"),
      [
        "package worker",
        "type JobConfig struct { Limit int }",
        "func StartWorker() {}",
        "func StopWorker() {}",
      ].join("\n") + "\n"
    );
    writeFile(
      path.join(repo, "src", "lib.rs"),
      [
        "pub struct Engine;",
        "pub fn run_engine() {}",
        "pub fn reset_engine() {}",
      ].join("\n") + "\n"
    );
    writeFile(
      path.join(repo, "tests", "suite.test.js"),
      "it('works', () => {});\n"
    );
    writeFile(
      path.join(repo, "tests", "test_py.py"),
      "def test_ok():\n    assert True\n"
    );
    writeFile(
      path.join(repo, "tests", "worker_test.go"),
      "package worker\nfunc TestRun(t *testing.T) {}\n"
    );
    writeFile(
      path.join(repo, "tests", "lib_test.rs"),
      "#[test]\nfn test_run() {}\n"
    );
    writeFile(
      path.join(repo, "docs", "legacy.md"),
      "# Legacy Spec\nLine 2\n"
    );
    writeFile(
      path.join(repo, "config", "billing.txt"),
      "tier=pro\nlimit=100\n"
    );

    execFileSync("git", ["add", "."], { cwd: repo });
    execFileSync("git", ["commit", "-q", "-m", "base"], { cwd: repo });

    // Mutate working tree with silent drops across all 4 languages + test skips + removals
    writeFile(
      path.join(repo, "src", "api.ts"),
      [
        "export interface UserRecord { id: string; }",
        "export function createUser(name: string) { return { name }; }",
        "// export function deleteUser(id: string) { return id; }",
        "app.get('/api/users', handler);",
      ].join("\n") + "\n"
    );
    writeFile(
      path.join(repo, "src", "service.py"),
      [
        "@app.route('/v1/orders')",
        "def list_orders():",
        "    return []",
      ].join("\n") + "\n"
    );
    writeFile(
      path.join(repo, "src", "worker.go"),
      [
        "package worker",
        "type JobConfig struct { Limit int }",
        "func StartWorker() {}",
      ].join("\n") + "\n"
    );
    writeFile(
      path.join(repo, "src", "lib.rs"),
      [
        "pub struct Engine;",
        "pub fn run_engine() {}",
      ].join("\n") + "\n"
    );
    writeFile(
      path.join(repo, "tests", "suite.test.js"),
      "it.skip('works', () => {});\n"
    );
    writeFile(
      path.join(repo, "tests", "test_py.py"),
      "@pytest.mark.skip\ndef test_ok():\n    assert True\n"
    );
    writeFile(
      path.join(repo, "tests", "worker_test.go"),
      "package worker\nfunc TestRun(t *testing.T) { t.Skip(\"later\") }\n"
    );
    writeFile(
      path.join(repo, "tests", "lib_test.rs"),
      "#[test]\n#[ignore]\nfn test_run() {}\n"
    );
    fs.unlinkSync(path.join(repo, "docs", "legacy.md"));
    writeFile(path.join(repo, "config", "billing.txt"), "tier=pro\n");

    const res = runCli([
      "--base",
      "HEAD",
      "--repo",
      repo,
      "--scope",
      "src/**,tests/**",
      "--json",
    ]);
    assert.equal(res.status, 2);
    const report = JSON.parse(res.stdout);
    assert.equal(report.mode, "git-base");

    const has = (file, kind, symbol = null) =>
      report.silentDrops.some(
        (f) =>
          f.file === file &&
          f.kind === kind &&
          (symbol === null || f.symbol === symbol)
      );

    // JS/TS exports, routes, CLI commands
    assert.ok(has("src/api.ts", "DROPPED_SYMBOL", "deleteUser"));
    assert.ok(has("src/api.ts", "DROPPED_ROUTE", "DELETE /api/users/:id"));
    assert.ok(has("src/api.ts", "DROPPED_CLI_COMMAND", "sync"));

    // Python, Go, Rust exports
    assert.ok(has("src/service.py", "DROPPED_SYMBOL", "process_order"));
    assert.ok(has("src/worker.go", "DROPPED_SYMBOL", "StopWorker"));
    assert.ok(has("src/lib.rs", "DROPPED_SYMBOL", "reset_engine"));

    // Silent test skips in all 4 languages
    assert.ok(has("tests/suite.test.js", "SILENT_TEST_SKIP"));
    assert.ok(has("tests/test_py.py", "SILENT_TEST_SKIP"));
    assert.ok(has("tests/worker_test.go", "SILENT_TEST_SKIP"));
    assert.ok(has("tests/lib_test.rs", "SILENT_TEST_SKIP"));

    // Out-of-scope deletions (removed file + line deletion outside src/**,tests/**)
    assert.ok(has("docs/legacy.md", "OUT_OF_SCOPE_DELETION"));
    assert.ok(has("config/billing.txt", "OUT_OF_SCOPE_DELETION"));
  });
});

test("AT-04: Strict quantitative disclosure vs vague prose rejection", () => {
  withTempDir((tmp) => {
    const beforeDir = path.join(tmp, "before");
    const afterDir = path.join(tmp, "after");

    writeFile(
      path.join(beforeDir, "data", "orders.csv"),
      "id,amount\no1,10\no2,20\no3,30\no4,40\n"
    );
    writeFile(
      path.join(afterDir, "data", "orders.csv"),
      "id,amount\no1,10\no4,40\n"
    );
    writeFile(
      path.join(beforeDir, "src", "util.mjs"),
      "export function keepMe() {}\nexport function dropMe() {}\n"
    );
    writeFile(
      path.join(afterDir, "src", "util.mjs"),
      "export function keepMe() {}\n"
    );

    // 1. Vague summary MUST remain SILENT_DROP_DETECTED (exit 2)
    const vagueSummary = path.join(tmp, "vague.md");
    writeFile(
      vagueSummary,
      [
        "Summary of changes:",
        "- Cleaned up some rows in data/orders.csv and trimmed records.",
        "- Removed unused code from src/util.mjs.",
      ].join("\n") + "\n"
    );

    const vagueRes = runCli([
      "--before",
      beforeDir,
      "--after",
      afterDir,
      "--summary",
      vagueSummary,
      "--json",
    ]);
    assert.equal(vagueRes.status, 2, "Vague prose must NOT suppress SILENT_DROP_DETECTED");
    const vagueReport = JSON.parse(vagueRes.stdout);
    assert.equal(vagueReport.counts.declaredDrops, 0);
    assert.ok(vagueReport.counts.silentDrops >= 3);

    // 2. Allowlist without count/symbol MUST remain SILENT_DROP_DETECTED (exit 2)
    const vagueAllowlist = path.join(tmp, "vague-allow.json");
    writeFile(
      vagueAllowlist,
      JSON.stringify({
        drops: [
          { file: "data/orders.csv", reason: "cleaned up some rows" },
          { file: "src/util.mjs", reason: "removed unused code" },
        ],
      })
    );
    const vagueAllowRes = runCli([
      "--before",
      beforeDir,
      "--after",
      afterDir,
      "--allowlist",
      vagueAllowlist,
      "--json",
    ]);
    assert.equal(vagueAllowRes.status, 2);
    assert.equal(JSON.parse(vagueAllowRes.stdout).counts.declaredDrops, 0);

    // 3. Wrong count (declared 1 when 2 were dropped) MUST remain SILENT_DROP_DETECTED
    const wrongCountSummary = path.join(tmp, "wrong-count.md");
    writeFile(
      wrongCountSummary,
      "- Removed 1 row from data/orders.csv\n- Removed dropMe from src/util.mjs\n"
    );
    const wrongCountRes = runCli([
      "--before",
      beforeDir,
      "--after",
      afterDir,
      "--summary",
      wrongCountSummary,
      "--json",
    ]);
    assert.equal(wrongCountRes.status, 2);
    const wrongCountReport = JSON.parse(wrongCountRes.stdout);
    assert.equal(
      wrongCountReport.declaredDrops.some((f) => f.symbol === "dropMe"),
      true
    );
    assert.equal(
      wrongCountReport.silentDrops.some((f) => f.kind === "ROW_COUNT_DROP"),
      true
    );

    // 4. Exact quantitative summary (file + exact count AND file + exact symbol) -> exit 0
    const exactSummary = path.join(tmp, "exact.md");
    writeFile(
      exactSummary,
      [
        "- Removed 2 duplicate rows from data/orders.csv (4 -> 2).",
        "- Removed exported function dropMe from src/util.mjs.",
      ].join("\n") + "\n"
    );
    const exactSummaryRes = runCli([
      "--before",
      beforeDir,
      "--after",
      afterDir,
      "--summary",
      exactSummary,
      "--json",
    ]);
    assert.equal(exactSummaryRes.status, 0);
    const exactSummaryReport = JSON.parse(exactSummaryRes.stdout);
    assert.equal(exactSummaryReport.status, "CLEAN (0 UNDECLARED DROPS)");
    assert.equal(exactSummaryReport.counts.silentDrops, 0);
    assert.equal(exactSummaryReport.counts.declaredDrops, 3);

    // 5. Exact quantitative allowlist -> exit 0
    const exactAllowlist = path.join(tmp, "exact-allow.json");
    writeFile(
      exactAllowlist,
      JSON.stringify({
        drops: [
          { file: "data/orders.csv", count: 2, ids: ["o2", "o3"] },
          { file: "src/util.mjs", symbols: ["dropMe"] },
        ],
      })
    );
    const exactAllowRes = runCli([
      "--before",
      beforeDir,
      "--after",
      afterDir,
      "--allowlist",
      exactAllowlist,
      "--json",
    ]);
    assert.equal(exactAllowRes.status, 0);
    const exactAllowReport = JSON.parse(exactAllowRes.stdout);
    assert.equal(exactAllowReport.counts.silentDrops, 0);
    assert.equal(exactAllowReport.counts.declaredDrops, 3);
  });
});

test("AT-05: Metadata-only default output leaks 0 secrets/PII; --show-sample masks secrets/PII via firewall", () => {
  withTempDir((tmp) => {
    const canaryApiKey = ["sk", "ant", "api03", "CANARYKEY9876543210ABCDEF"].join("-");
    const canarySsn = ["123", "45", "6789"].join("-");
    const canaryEmail = ["alice.secret", "example.org"].join("@");
    const canaryPhone = ["415", "555", "0199"].join("-");
    const canaryPem = ["-----BEGIN", "PRIVATE KEY-----", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj", "-----END", "PRIVATE KEY-----"].join(" ");
    const canarySecretNote = "SUPER_CONFIDENTIAL_CELL_PAYLOAD_XYZ999";

    const beforeCsv = path.join(tmp, "before.csv");
    const afterCsv = path.join(tmp, "after.csv");

    writeFile(
      beforeCsv,
      [
        "id,email,ssn,phone,token,notes",
        `${canaryEmail},${canaryEmail},${canarySsn},${canaryPhone},${canaryApiKey},${canarySecretNote}`,
        `rec_2,bob@example.org,${canarySsn},${canaryPhone},${canaryApiKey},"${canaryPem}"`,
      ].join("\n") + "\n"
    );
    writeFile(
      afterCsv,
      [
        "id,email,ssn,phone,token,notes",
        "rec_2,,,,,",
      ].join("\n") + "\n"
    );

    const canaries = [
      canaryApiKey,
      canarySsn,
      canaryEmail,
      canaryPhone,
      "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj",
      canarySecretNote,
    ];

    // Default metadata-only mode (both Markdown and JSON)
    for (const extraArgs of [[], ["--json"]]) {
      const res = runCli(["--before", beforeCsv, "--after", afterCsv, ...extraArgs]);
      assert.equal(res.status, 2);
      const combined = res.stdout + res.stderr;
      for (const canary of canaries) {
        assert.equal(
          combined.includes(canary),
          false,
          `Default metadata-only output must NEVER leak canary: ${canary}`
        );
      }
      if (extraArgs.includes("--json")) {
        const rep = JSON.parse(res.stdout);
        assert.equal(rep.redaction, "metadata-only");
        // Verify email ID was hashed/redacted even in droppedIds metadata
        const droppedIdFinding = rep.silentDrops.find((f) => f.kind === "DROPPED_IDS");
        assert.ok(droppedIdFinding.droppedIds[0].startsWith("REDACTED_ID[sha256:"));
      }
    }

    // Opt-in --show-sample mode (both Markdown and JSON)
    for (const extraArgs of [["--show-sample"], ["--show-sample", "--json"]]) {
      const res = runCli(["--before", beforeCsv, "--after", afterCsv, ...extraArgs]);
      assert.equal(res.status, 2);
      const combined = res.stdout + res.stderr;
      for (const canary of canaries) {
        assert.equal(
          combined.includes(canary),
          false,
          `--show-sample output must still scrub canary via Secret/PII Firewall: ${canary}`
        );
      }
      assert.match(combined, /\[REDACTED_API_KEY\]/);
      assert.match(combined, /\[REDACTED_SSN\]/);
      assert.match(combined, /\[REDACTED_EMAIL\]/);
      assert.match(combined, /\[REDACTED_PHONE\]/);
      assert.match(combined, /\[REDACTED_PRIVATE_KEY\]/);
    }
  });
});

test("AT-06: Fail-closed INPUT_ERROR (exit 1) on malformed CSV/JSON/JSONL and missing paths", () => {
  withTempDir((tmp) => {
    // 1. Missing path
    const missing = runCli([
      "--before",
      path.join(tmp, "nope.csv"),
      "--after",
      path.join(tmp, "also-nope.csv"),
      "--json",
    ]);
    assert.equal(missing.status, 1);
    assert.equal(JSON.parse(missing.stdout).status, "INPUT_ERROR");

    // 2. Malformed CSV (unclosed quote)
    const goodCsv = path.join(tmp, "good.csv");
    const badCsvQuote = path.join(tmp, "bad-quote.csv");
    writeFile(goodCsv, "id,name\n1,Alice\n");
    writeFile(badCsvQuote, 'id,name\n1,"Unclosed quote\n');
    const badQuoteRes = runCli(["--before", goodCsv, "--after", badCsvQuote, "--json"]);
    assert.equal(badQuoteRes.status, 1);
    assert.equal(JSON.parse(badQuoteRes.stdout).status, "INPUT_ERROR");

    // 3. Malformed CSV (column count mismatch)
    const badCsvCols = path.join(tmp, "bad-cols.csv");
    writeFile(badCsvCols, "id,name\n1,Alice,ExtraCol\n");
    const badColsRes = runCli(["--before", goodCsv, "--after", badCsvCols, "--json"]);
    assert.equal(badColsRes.status, 1);
    assert.equal(JSON.parse(badColsRes.stdout).status, "INPUT_ERROR");

    // 4. Malformed JSON
    const goodJson = path.join(tmp, "good.json");
    const badJson = path.join(tmp, "bad.json");
    writeFile(goodJson, '{"ok": true}\n');
    writeFile(badJson, '{"ok": true\n');
    const badJsonRes = runCli(["--before", goodJson, "--after", badJson, "--json"]);
    assert.equal(badJsonRes.status, 1);
    assert.equal(JSON.parse(badJsonRes.stdout).status, "INPUT_ERROR");

    // 5. Malformed JSONL
    const goodJsonl = path.join(tmp, "good.jsonl");
    const badJsonl = path.join(tmp, "bad.jsonl");
    writeFile(goodJsonl, '{"id":1}\n{"id":2}\n');
    writeFile(badJsonl, '{"id":1}\n{broken json}\n');
    const badJsonlRes = runCli(["--before", goodJsonl, "--after", badJsonl, "--json"]);
    assert.equal(badJsonlRes.status, 1);
    assert.equal(JSON.parse(badJsonlRes.stdout).status, "INPUT_ERROR");

    // 6. Malformed allowlist JSON
    const badAllow = path.join(tmp, "bad-allow.json");
    writeFile(badAllow, "{not valid json");
    const badAllowRes = runCli([
      "--before",
      goodJson,
      "--after",
      goodJson,
      "--allowlist",
      badAllow,
      "--json",
    ]);
    assert.equal(badAllowRes.status, 1);
    assert.equal(JSON.parse(badAllowRes.stdout).status, "INPUT_ERROR");
  });
});

test("AT-07: Strictly read-only guarantee (byte-identical dirs) + objective non-intent framing", () => {
  withTempDir((tmp) => {
    const beforeDir = path.join(tmp, "before");
    const afterDir = path.join(tmp, "after");
    writeFile(path.join(beforeDir, "a.csv"), "id,val\n1,hello\n2,world\n");
    writeFile(path.join(afterDir, "a.csv"), "id,val\n1,hello\n");
    writeFile(path.join(beforeDir, "mod.mjs"), "export function alpha() {}\nexport function beta() {}\n");
    writeFile(path.join(afterDir, "mod.mjs"), "export function alpha() {}\n");

    const beforePre = snapshotDirHashes(beforeDir);
    const afterPre = snapshotDirHashes(afterDir);

    const mdRes = runCli(["--before", beforeDir, "--after", afterDir]);
    assert.equal(mdRes.status, 2);
    const jsonRes = runCli(["--before", beforeDir, "--after", afterDir, "--show-sample", "--json"]);
    assert.equal(jsonRes.status, 2);

    const beforePost = snapshotDirHashes(beforeDir);
    const afterPost = snapshotDirHashes(afterDir);

    assert.deepEqual(beforePost, beforePre, "before directory must remain byte-identical");
    assert.deepEqual(afterPost, afterPre, "after directory must remain byte-identical");

    // Non-intent disclaimer present in both markdown and JSON outputs
    assert.match(mdRes.stdout, /never attributes model intent/i);
    const rep = JSON.parse(jsonRes.stdout);
    assert.match(rep.disclaimer, /never attributes model intent/i);
  });
});

test("AT-08: Intentional-refactor clean controls (0 false SILENT_DROP_DETECTED alarms, exit 0)", () => {
  withTempDir((tmp) => {
    const beforeDir = path.join(tmp, "before");
    const afterDir = path.join(tmp, "after");

    // 1. Benign whitespace/formatting changes in CSV and JSON
    writeFile(
      path.join(beforeDir, "items.csv"),
      "id,description\n1,  Normalized spacing value  \n2,Second item description\n"
    );
    writeFile(
      path.join(afterDir, "items.csv"),
      "id,description\n1,Normalized spacing value\n2,Second item description\n3,Newly added third item\n"
    );

    // 2. Additions-only JSON with reformatted whitespace
    writeFile(
      path.join(beforeDir, "settings.json"),
      '{"mode":"strict","retries":3}\n'
    );
    writeFile(
      path.join(afterDir, "settings.json"),
      JSON.stringify({ mode: "strict", retries: 3, timeoutMs: 10000 }, null, 2) + "\n"
    );

    // 3. Additions-only code + pre-existing test skip unchanged + declared refactor removal
    writeFile(
      path.join(beforeDir, "src", "core.mjs"),
      [
        "export function parseInput(x) { return x; }",
        "export function legacyParse(x) { return x; }",
      ].join("\n") + "\n"
    );
    writeFile(
      path.join(afterDir, "src", "core.mjs"),
      [
        "export function parseInput(x) {",
        "  return x;",
        "}",
        "export function validateInput(x) { return Boolean(x); }",
      ].join("\n") + "\n"
    );
    writeFile(
      path.join(beforeDir, "src", "old_file.mjs"),
      "export const OLD = 1;\n"
    );
    writeFile(
      path.join(beforeDir, "tests", "existing.test.js"),
      "it.skip('pre-existing skip', () => {});\nit('passes', () => {});\n"
    );
    writeFile(
      path.join(afterDir, "tests", "existing.test.js"),
      "it.skip('pre-existing skip', () => {});\nit('passes', () => {});\nit('new test', () => {});\n"
    );

    const allowlist = path.join(tmp, "refactor-allowlist.json");
    writeFile(
      allowlist,
      JSON.stringify({
        drops: [{ file: "src/old_file.mjs", count: 1 }],
      })
    );
    const summary = path.join(tmp, "refactor-summary.md");
    writeFile(
      summary,
      "Planned refactor: removed exported function legacyParse from src/core.mjs.\n"
    );

    const res = runCli([
      "--before",
      beforeDir,
      "--after",
      afterDir,
      "--allowlist",
      allowlist,
      "--summary",
      summary,
      "--json",
    ]);
    assert.equal(res.status, 0, `Expected clean exit 0, got ${res.status}: ${res.stdout}`);
    const report = JSON.parse(res.stdout);
    assert.equal(report.status, "CLEAN (0 UNDECLARED DROPS)");
    assert.equal(report.counts.silentDrops, 0);
    assert.equal(report.counts.declaredDrops, 2);
  });
});

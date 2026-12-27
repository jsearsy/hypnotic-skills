import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const SKILL_DIR = path.resolve(TEST_DIR, "..");
const CLI_PATH = path.join(SKILL_DIR, "scripts", "profile_ops.mjs");
const SKILL_MD_PATH = path.join(SKILL_DIR, "SKILL.md");
const RUBRICS_MD_PATH = path.join(SKILL_DIR, "references", "rubrics.md");

function runCli(args, envOverrides = {}) {
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
    encoding: "utf8",
    env: { ...process.env, ...envOverrides },
  });
  let stdoutJson = null;
  let stderrJson = null;
  try {
    if (res.stdout.trim().startsWith("{")) {
      stdoutJson = JSON.parse(res.stdout);
    }
  } catch {
    // Non-JSON stdout (e.g., human inspect or help output).
  }
  try {
    if (res.stderr.trim().startsWith("{")) {
      stderrJson = JSON.parse(res.stderr);
    }
  } catch {
    // Non-JSON stderr.
  }
  return {
    status: res.status,
    stdout: res.stdout,
    stderr: res.stderr,
    stdoutJson,
    stderrJson,
  };
}

function makeTempDir(prefix = "tma-test-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function initGitRepo(dir) {
  const res = spawnSync("git", ["init", "-q"], { cwd: dir, encoding: "utf8" });
  assert.equal(res.status, 0, `git init failed: ${res.stderr}`);
}

function cleanupTempDir(dir) {
  try {
    const gi = path.join(dir, ".gitignore");
    if (fs.existsSync(gi)) {
      fs.chmodSync(gi, 0o644);
    }
  } catch {
    // Ignore permission reset errors during cleanup.
  }
  fs.rmSync(dir, { recursive: true, force: true });
}

test("AT-01: Auto-Gitignore Enforcement & Fail-Closed Read-Only Guard", () => {
  const repoDir = makeTempDir("tma-at01-ok-");
  const roRepoDir = makeTempDir("tma-at01-ro-");
  const crlfRepoDir = makeTempDir("tma-at01-crlf-");

  try {
    // 1. Standard git repo auto-adds .harness/learner-profile.local.json
    initGitRepo(repoDir);
    const writeRes = runCli([
      "write-repo",
      "--repo",
      repoDir,
      "--json",
      JSON.stringify({
        topic: "router-lifecycle",
        level: 1,
        lastVerifiedISO: "2026-12-27T12:00:00.000Z",
      }),
      "--confirm",
    ]);
    assert.equal(writeRes.status, 0, writeRes.stderr);
    assert.equal(writeRes.stdoutJson.ok, true);
    assert.equal(writeRes.stdoutJson.gitignore.added, true);
    assert.equal(writeRes.stdoutJson.gitignore.ignored, true);

    const giContent = fs.readFileSync(path.join(repoDir, ".gitignore"), "utf8");
    assert.match(giContent, /^\.harness\/learner-profile\.local\.json$/m);

    const checkIgnore = spawnSync(
      "git",
      ["check-ignore", "-q", ".harness/learner-profile.local.json"],
      { cwd: repoDir }
    );
    assert.equal(checkIgnore.status, 0, "git check-ignore must return 0");

    const statusRes = spawnSync("git", ["status", "--porcelain"], {
      cwd: repoDir,
      encoding: "utf8",
    });
    assert.equal(statusRes.status, 0);
    assert.equal(
      statusRes.stdout.includes("learner-profile.local.json"),
      false,
      "git status must stay clean of learner-profile.local.json"
    );

    // 2. Idempotent init-gitignore does not duplicate entries
    const secondGi = runCli(["init-gitignore", "--repo", repoDir, "--confirm"]);
    assert.equal(secondGi.status, 0);
    assert.equal(secondGi.stdoutJson.added, false);
    const matches = fs
      .readFileSync(path.join(repoDir, ".gitignore"), "utf8")
      .split(/\r?\n/)
      .filter((l) => l.trim() === ".harness/learner-profile.local.json");
    assert.equal(matches.length, 1);

    // 3. Preserves CRLF line endings when appending to existing CRLF .gitignore
    initGitRepo(crlfRepoDir);
    fs.writeFileSync(
      path.join(crlfRepoDir, ".gitignore"),
      "node_modules/\r\ndist/\r\n",
      "utf8"
    );
    const crlfRes = runCli(["init-gitignore", "--repo", crlfRepoDir, "--confirm"]);
    assert.equal(crlfRes.status, 0);
    const crlfAfter = fs.readFileSync(
      path.join(crlfRepoDir, ".gitignore"),
      "utf8"
    );
    assert.equal(
      crlfAfter,
      "node_modules/\r\ndist/\r\n.harness/learner-profile.local.json\r\n"
    );

    // 4. Read-only .gitignore without ignore rule fails closed with zero profile bytes written
    initGitRepo(roRepoDir);
    const roGitignore = path.join(roRepoDir, ".gitignore");
    fs.writeFileSync(roGitignore, "node_modules/\n", "utf8");
    fs.chmodSync(roGitignore, 0o444);

    const failRes = runCli([
      "write-repo",
      "--repo",
      roRepoDir,
      "--topic",
      "auth-boundary",
      "--level",
      "1",
      "--confirm",
    ]);
    assert.equal(failRes.status, 1, "unwritable .gitignore must fail closed");
    assert.equal(failRes.stderrJson.code, "GITIGNORE_FAILED");
    assert.equal(
      fs.existsSync(
        path.join(roRepoDir, ".harness", "learner-profile.local.json")
      ),
      false,
      "zero profile bytes may be written when .gitignore fails"
    );
  } finally {
    cleanupTempDir(repoDir);
    cleanupTempDir(roRepoDir);
    cleanupTempDir(crlfRepoDir);
  }
});

test("AT-02: Explicit Consent Gate (--confirm) Exits 2 With Zero Mutations", () => {
  const tmpDir = makeTempDir("tma-at02-");
  const repoDir = path.join(tmpDir, "repo");
  const globalPath = path.join(tmpDir, "config", "preferences.json");
  fs.mkdirSync(repoDir, { recursive: true });
  initGitRepo(repoDir);

  try {
    // write-global without --confirm
    const wgRes = runCli([
      "write-global",
      "--global",
      globalPath,
      "--json",
      JSON.stringify({ modality: "visual", pace: "standard", anchors: ["sql"] }),
    ]);
    assert.equal(wgRes.status, 2);
    assert.equal(wgRes.stderrJson.code, "CONSENT_REQUIRED");
    assert.equal(fs.existsSync(globalPath), false);

    // write-repo without --confirm
    const wrRes = runCli([
      "write-repo",
      "--repo",
      repoDir,
      "--json",
      JSON.stringify({ topic: "state-machine", level: 1 }),
    ]);
    assert.equal(wrRes.status, 2);
    assert.equal(wrRes.stderrJson.code, "CONSENT_REQUIRED");
    assert.equal(fs.existsSync(path.join(repoDir, ".harness")), false);
    assert.equal(fs.existsSync(path.join(repoDir, ".gitignore")), false);

    // Create valid profiles WITH --confirm, then verify wipe WITHOUT --confirm leaves them untouched
    assert.equal(
      runCli([
        "write-global",
        "--global",
        globalPath,
        "--json",
        JSON.stringify({ modality: "visual", pace: "fast", anchors: ["rust"] }),
        "--confirm",
      ]).status,
      0
    );
    assert.equal(
      runCli([
        "write-repo",
        "--repo",
        repoDir,
        "--topic",
        "state-machine",
        "--level",
        "1",
        "--confirm",
      ]).status,
      0
    );

    const wipeRes = runCli([
      "wipe",
      "--global",
      globalPath,
      "--repo",
      repoDir,
      "--scope",
      "all",
    ]);
    assert.equal(wipeRes.status, 2);
    assert.equal(wipeRes.stderrJson.code, "CONSENT_REQUIRED");
    assert.equal(fs.existsSync(globalPath), true);
    assert.equal(
      fs.existsSync(
        path.join(repoDir, ".harness", "learner-profile.local.json")
      ),
      true
    );
  } finally {
    cleanupTempDir(tmpDir);
  }
});

test("AT-03: Ephemeral Mode (--no-profile) & Clean Read Defaults Without File Creation", () => {
  const tmpDir = makeTempDir("tma-at03-");
  const configDir = path.join(tmpDir, "missing-config");
  const globalPath = path.join(configDir, "preferences.json");
  const repoDir = path.join(tmpDir, "empty-repo");
  fs.mkdirSync(repoDir, { recursive: true });

  try {
    const ephRes = runCli([
      "read",
      "--global",
      globalPath,
      "--repo",
      repoDir,
      "--no-profile",
    ]);
    assert.equal(ephRes.status, 0);
    assert.deepEqual(ephRes.stdoutJson, {
      ephemeral: true,
      global: null,
      repo: null,
    });
    assert.equal(fs.existsSync(configDir), false);
    assert.equal(fs.existsSync(path.join(repoDir, ".harness")), false);

    // Standard read when files do not exist returns clean defaults and creates nothing
    const defRes = runCli(["read", "--global", globalPath, "--repo", repoDir]);
    assert.equal(defRes.status, 0);
    assert.equal(defRes.stdoutJson.ephemeral, false);
    assert.equal(
      defRes.stdoutJson.global.schemaVersion,
      "teach-me-anything.global.v1"
    );
    assert.equal(
      defRes.stdoutJson.repo.schemaVersion,
      "teach-me-anything.repo.v1"
    );
    assert.deepEqual(defRes.stdoutJson.repo.topics, {});
    assert.equal(defRes.stdoutJson.meta.globalExists, false);
    assert.equal(defRes.stdoutJson.meta.repoExists, false);
    assert.equal(fs.existsSync(configDir), false);
    assert.equal(fs.existsSync(path.join(repoDir, ".harness")), false);
  } finally {
    cleanupTempDir(tmpDir);
  }
});

test("AT-04: Secret Firewall & Deny Wall Block Across topic, gapHint, and anchors", () => {
  const tmpDir = makeTempDir("tma-at04-");
  const globalPath = path.join(tmpDir, "preferences.json");
  const repoDir = path.join(tmpDir, "repo");
  fs.mkdirSync(repoDir, { recursive: true });
  initGitRepo(repoDir);

  const secretSamples = [
    "ghp_1234567890abcdef1234",
    "github_pat_1234567890abcdef1234",
    "sk_live_1234567890abcdef",
    "sk-ant-api03-1234567890abcdef",
    "AKIAIOSFODNN7EXAMPLE",
    "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqe",
    "-----BEGIN RSA PRIVATE KEY-----",
    "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature123",
    "check .env before deploy",
    "read budget_ledger.json values",
    "parse operator.local.json settings",
    "SSN 123-45-6789",
    "contact alice@example.com",
  ];

  try {
    for (const secret of secretSamples) {
      // Blocked in repo gapHint
      const resGap = runCli([
        "write-repo",
        "--repo",
        repoDir,
        "--json",
        JSON.stringify({
          topic: "security-check",
          level: 1,
          gapHint: secret,
          lastVerifiedISO: "2026-12-27T12:00:00.000Z",
        }),
        "--confirm",
      ]);
      assert.equal(
        resGap.status,
        1,
        `Expected Secret Firewall block in gapHint for: ${secret}`
      );
      assert.equal(resGap.stderrJson.code, "SECRET_FIREWALL");

      // Blocked in global anchors
      const resAnchor = runCli([
        "write-global",
        "--global",
        globalPath,
        "--json",
        JSON.stringify({
          modality: "visual",
          pace: "standard",
          anchors: [secret],
        }),
        "--confirm",
      ]);
      assert.equal(
        resAnchor.status,
        1,
        `Expected Secret Firewall block in anchors for: ${secret}`
      );
      assert.equal(resAnchor.stderrJson.code, "SECRET_FIREWALL");
    }

    // Blocked in repo topic slug
    const resTopic = runCli([
      "write-repo",
      "--repo",
      repoDir,
      "--json",
      JSON.stringify({
        topic: "budget_ledger.json",
        level: 1,
      }),
      "--confirm",
    ]);
    assert.equal(resTopic.status, 1);
    assert.equal(resTopic.stderrJson.code, "SECRET_FIREWALL");

    assert.equal(fs.existsSync(globalPath), false);
    assert.equal(
      fs.existsSync(
        path.join(repoDir, ".harness", "learner-profile.local.json")
      ),
      false
    );
  } finally {
    cleanupTempDir(tmpDir);
  }
});

test("AT-05: Global Scope Zero-Repo-Data Wall & 0600 Atomic Write", () => {
  const tmpDir = makeTempDir("tma-at05-");
  const globalPath = path.join(tmpDir, "preferences.json");
  const repoDir = path.join(tmpDir, "acme-payments");
  fs.mkdirSync(repoDir, { recursive: true });

  try {
    const blockedAnchors = [
      "my-repo/src",
      "https://github.com/org/repo",
      "git@github.com:org/repo.git",
      "C:\\work\\repo",
      "acme-payments",
    ];

    for (const bad of blockedAnchors) {
      const res = runCli([
        "write-global",
        "--global",
        globalPath,
        "--repo",
        repoDir,
        "--anchors",
        `${bad},typescript`,
        "--modality",
        "visual",
        "--confirm",
      ]);
      assert.equal(res.status, 1, `Expected REPO_DATA_IN_GLOBAL for: ${bad}`);
      assert.equal(res.stderrJson.code, "REPO_DATA_IN_GLOBAL");
    }

    // Forbidden repo-scoped key in global JSON payload
    const badKeyRes = runCli([
      "write-global",
      "--global",
      globalPath,
      "--json",
      JSON.stringify({
        modality: "visual",
        pace: "standard",
        anchors: ["typescript"],
        repoPath: "/work/secret-repo",
      }),
      "--confirm",
    ]);
    assert.equal(badKeyRes.status, 1);
    assert.equal(badKeyRes.stderrJson.code, "REPO_DATA_IN_GLOBAL");
    assert.equal(fs.existsSync(globalPath), false);

    // Clean anchors succeed with 0600 mode
    const okRes = runCli([
      "write-global",
      "--global",
      globalPath,
      "--json",
      JSON.stringify({
        modality: "code-first",
        pace: "fast",
        anchors: ["typescript", "rust", "sql"],
      }),
      "--confirm",
    ]);
    assert.equal(okRes.status, 0, okRes.stderr);
    assert.equal(okRes.stdoutJson.ok, true);
    assert.deepEqual(okRes.stdoutJson.profile.anchors, [
      "typescript",
      "rust",
      "sql",
    ]);

    if (process.platform !== "win32") {
      const mode = fs.statSync(globalPath).mode & 0o777;
      assert.equal(mode, 0o600, "global preferences file must be chmod 0600");
    }
  } finally {
    cleanupTempDir(tmpDir);
  }
});

test("AT-06: Hard 4 KB Byte Ceiling & 40-Topic Cap With --evict-oldest", () => {
  const tmpDir = makeTempDir("tma-at06-");
  const repoDir = path.join(tmpDir, "repo");
  fs.mkdirSync(repoDir, { recursive: true });
  initGitRepo(repoDir);

  try {
    // Seed 40 topics (compact UTC timestamps without .000Z fit all 40 cleanly <= 4096 bytes)
    const topics = {};
    for (let i = 1; i <= 40; i += 1) {
      const slug = `t${String(i).padStart(2, "0")}`;
      const day = String(1 + (i % 20)).padStart(2, "0");
      const level = i === 7 ? 3 : i === 12 ? 3 : 1;
      const verified =
        i === 7
          ? "2026-12-01T10:00:00Z"
          : i === 12
            ? "2026-12-05T10:00:00Z"
            : `2026-12-${day}T12:00:00Z`;
      topics[slug] = { level, lastVerifiedISO: verified };
    }

    const seedRes = runCli([
      "write-repo",
      "--repo",
      repoDir,
      "--json",
      JSON.stringify({
        schemaVersion: "teach-me-anything.repo.v1",
        updatedAtISO: "2026-12-27T12:00:00Z",
        topics,
      }),
      "--confirm",
    ]);
    assert.equal(seedRes.status, 0, seedRes.stderr);
    assert.equal(seedRes.stdoutJson.topicCount, 40);
    assert.ok(seedRes.stdoutJson.bytes <= 4096);

    // 41st topic WITHOUT --evict-oldest must fail closed with TOPIC_CAP_EXCEEDED
    const fail41 = runCli([
      "write-repo",
      "--repo",
      repoDir,
      "--topic",
      "t41",
      "--level",
      "2",
      "--verified-at",
      "2026-12-27T12:00:00Z",
      "--confirm",
    ]);
    assert.equal(fail41.status, 1);
    assert.equal(fail41.stderrJson.code, "TOPIC_CAP_EXCEEDED");

    // 41st topic WITH --evict-oldest evicts oldest level===3 topic (t07) first
    const ok41 = runCli([
      "write-repo",
      "--repo",
      repoDir,
      "--topic",
      "t41",
      "--level",
      "2",
      "--verified-at",
      "2026-12-27T12:00:00Z",
      "--evict-oldest",
      "--confirm",
    ]);
    assert.equal(ok41.status, 0, ok41.stderr);
    assert.equal(ok41.stdoutJson.topicCount, 40);
    assert.ok(ok41.stdoutJson.bytes <= 4096);
    assert.deepEqual(ok41.stdoutJson.evicted, ["t07"]);
    assert.equal("t07" in ok41.stdoutJson.profile.topics, false);
    assert.equal("t41" in ok41.stdoutJson.profile.topics, true);

    // Pushing serialized JSON > 4096 bytes without --evict-oldest fails with SIZE_CAP_EXCEEDED
    const hugeHint = "x".repeat(115);
    const oversizedTopics = {};
    for (let i = 1; i <= 25; i += 1) {
      oversizedTopics[`long-topic-name-number-${String(i).padStart(2, "0")}`] = {
        level: 2,
        lastVerifiedISO: "2026-12-27T12:00:00.000Z",
        gapHint: hugeHint,
      };
    }
    const failSize = runCli([
      "write-repo",
      "--repo",
      repoDir,
      "--json",
      JSON.stringify({
        schemaVersion: "teach-me-anything.repo.v1",
        updatedAtISO: "2026-12-27T12:00:00.000Z",
        topics: oversizedTopics,
      }),
      "--confirm",
    ]);
    assert.equal(failSize.status, 1);
    assert.equal(failSize.stderrJson.code, "SIZE_CAP_EXCEEDED");
  } finally {
    cleanupTempDir(tmpDir);
  }
});

test("AT-07: Zero Transcripts / Zero Wrong Answers Strict Schema Validation", () => {
  const tmpDir = makeTempDir("tma-at07-");

  try {
    const forbiddenFields = [
      "transcript",
      "wrongAnswers",
      "messages",
      "attempts",
      "history",
      "rawPrompt",
      "unknownExtra",
    ];

    for (const field of forbiddenFields) {
      const badTopPath = path.join(tmpDir, `bad-top-${field}.json`);
      fs.writeFileSync(
        badTopPath,
        JSON.stringify({
          schemaVersion: "teach-me-anything.repo.v1",
          updatedAtISO: "2026-12-27T12:00:00.000Z",
          topics: {},
          [field]: "forbidden-value",
        }),
        "utf8"
      );

      const resTop = runCli([
        "validate",
        "--file",
        badTopPath,
        "--kind",
        "repo",
      ]);
      assert.equal(resTop.status, 1, `Expected reject for top-level ${field}`);
      assert.equal(resTop.stderrJson.code, "SCHEMA_UNKNOWN_FIELD");

      const badTopicPath = path.join(tmpDir, `bad-topic-${field}.json`);
      fs.writeFileSync(
        badTopicPath,
        JSON.stringify({
          schemaVersion: "teach-me-anything.repo.v1",
          updatedAtISO: "2026-12-27T12:00:00.000Z",
          topics: {
            "node-1": {
              level: 1,
              lastVerifiedISO: "2026-12-27T12:00:00.000Z",
              nextReviewISO: "2026-12-28T12:00:00.000Z",
              [field]: ["bad"],
            },
          },
        }),
        "utf8"
      );

      const resTopic = runCli([
        "validate",
        "--file",
        badTopicPath,
        "--scope",
        "repo",
      ]);
      assert.equal(resTopic.status, 1, `Expected reject for topic ${field}`);
      assert.equal(resTopic.stderrJson.code, "SCHEMA_UNKNOWN_FIELD");
    }

    // Valid global & repo files pass validate with exit 0
    const validGlobalPath = path.join(tmpDir, "valid-global.json");
    fs.writeFileSync(
      validGlobalPath,
      JSON.stringify({
        schemaVersion: "teach-me-anything.global.v1",
        updatedAtISO: "2026-12-27T12:00:00.000Z",
        modality: "visual",
        pace: "standard",
        anchors: ["typescript", "postgres"],
      }),
      "utf8"
    );
    const okGlobal = runCli([
      "validate",
      "--file",
      validGlobalPath,
      "--kind",
      "global",
    ]);
    assert.equal(okGlobal.status, 0);
    assert.equal(okGlobal.stdoutJson.ok, true);
    assert.deepEqual(okGlobal.stdoutJson.violations, []);
  } finally {
    cleanupTempDir(tmpDir);
  }
});

test("AT-08: Deterministic 0d / 1d / 4d / 14d Spaced Repetition & due Filtering", () => {
  const tmpDir = makeTempDir("tma-at08-");
  const repoDir = path.join(tmpDir, "repo");
  fs.mkdirSync(repoDir, { recursive: true });
  initGitRepo(repoDir);

  const verifiedAt = "2026-12-27T12:00:00.000Z";
  const expected = [
    { slug: "topic-l0", level: 0, next: "2026-12-27T12:00:00.000Z" },
    { slug: "topic-l1", level: 1, next: "2026-12-28T12:00:00.000Z" },
    { slug: "topic-l2", level: 2, next: "2026-12-31T12:00:00.000Z" },
    { slug: "topic-l3", level: 3, next: "2027-01-10T12:00:00.000Z" },
  ];

  try {
    for (const item of expected) {
      const res = runCli([
        "write-repo",
        "--repo",
        repoDir,
        "--topic",
        item.slug,
        "--level",
        String(item.level),
        "--verified-at",
        verifiedAt,
        "--confirm",
      ]);
      assert.equal(res.status, 0, res.stderr);
      assert.equal(
        res.stdoutJson.profile.topics[item.slug].nextReviewISO,
        item.next
      );
    }

    // Check both --now and --as-of flags
    for (const flag of ["--now", "--as-of"]) {
      const dueRes = runCli([
        "due",
        "--repo",
        repoDir,
        flag,
        "2026-12-31T12:00:00.000Z",
      ]);
      assert.equal(dueRes.status, 0, dueRes.stderr);
      assert.equal(dueRes.stdoutJson.totalTopics, 4);
      assert.equal(dueRes.stdoutJson.dueCount, 3);
      assert.deepEqual(
        dueRes.stdoutJson.due.map((d) => d.topic),
        ["topic-l0", "topic-l1", "topic-l2"]
      );
    }
  } finally {
    cleanupTempDir(tmpDir);
  }
});

test("AT-09: inspect (Human & JSON) & 1-Command wipe Preserving Sibling Files", () => {
  const tmpDir = makeTempDir("tma-at09-");
  const globalPath = path.join(tmpDir, "preferences.json");
  const repoDir = path.join(tmpDir, "repo");
  fs.mkdirSync(repoDir, { recursive: true });
  initGitRepo(repoDir);

  try {
    assert.equal(
      runCli([
        "write-global",
        "--global",
        globalPath,
        "--json",
        JSON.stringify({ modality: "socratic", pace: "thorough", anchors: ["go"] }),
        "--confirm",
      ]).status,
      0
    );
    assert.equal(
      runCli([
        "write-repo",
        "--repo",
        repoDir,
        "--topic",
        "lockfile-guard",
        "--level",
        "2",
        "--gap-hint",
        "Check sha256 digest mismatch path",
        "--confirm",
      ]).status,
      0
    );

    const siblingPath = path.join(repoDir, ".harness", "sibling-keep.json");
    fs.writeFileSync(siblingPath, '{"keep":true}\n', "utf8");

    // JSON inspect
    const inspectJson = runCli([
      "inspect",
      "--global",
      globalPath,
      "--repo",
      repoDir,
      "--json",
    ]);
    assert.equal(inspectJson.status, 0);
    assert.equal(inspectJson.stdoutJson.global.exists, true);
    assert.equal(inspectJson.stdoutJson.global.valid, true);
    assert.equal(inspectJson.stdoutJson.repo.exists, true);
    assert.equal(inspectJson.stdoutJson.repo.ignored, true);
    assert.equal(inspectJson.stdoutJson.repo.topicCount, 1);
    assert.ok(inspectJson.stdoutJson.repo.bytes > 0);
    assert.ok(inspectJson.stdoutJson.repo.bytes <= 4096);

    // Human inspect
    const inspectHuman = runCli([
      "inspect",
      "--global",
      globalPath,
      "--repo",
      repoDir,
    ]);
    assert.equal(inspectHuman.status, 0);
    assert.match(inspectHuman.stdout, /Global Preferences/);
    assert.match(inspectHuman.stdout, /Repo Mastery Profile/);
    assert.match(inspectHuman.stdout, /lockfile-guard/);

    // Wipe repo only: preserves sibling .harness file, .gitignore, and global prefs
    const wipeRepo = runCli([
      "wipe",
      "--global",
      globalPath,
      "--repo",
      repoDir,
      "--scope",
      "repo",
      "--confirm",
    ]);
    assert.equal(wipeRepo.status, 0);
    assert.equal(wipeRepo.stdoutJson.ok, true);
    assert.equal(wipeRepo.stdoutJson.wiped.length, 1);
    assert.equal(wipeRepo.stdoutJson.wiped[0].existedBefore, true);
    assert.equal(wipeRepo.stdoutJson.wiped[0].existsAfter, false);
    assert.equal(
      fs.existsSync(
        path.join(repoDir, ".harness", "learner-profile.local.json")
      ),
      false
    );
    assert.equal(fs.existsSync(siblingPath), true);
    assert.equal(fs.existsSync(path.join(repoDir, ".gitignore")), true);
    assert.equal(fs.existsSync(globalPath), true);

    // Wipe global cleanly
    const wipeGlobal = runCli([
      "wipe",
      "--global",
      globalPath,
      "--scope",
      "global",
      "--confirm",
    ]);
    assert.equal(wipeGlobal.status, 0);
    assert.equal(fs.existsSync(globalPath), false);
  } finally {
    cleanupTempDir(tmpDir);
  }
});

test("AT-10: Static Zero-Egress, Tier-1 Hygiene, Dash-Free & CCO Guardrail Lint", () => {
  const cliSource = fs.readFileSync(CLI_PATH, "utf8").replace(/\r\n/g, "\n");
  const skillBytes = fs.readFileSync(SKILL_MD_PATH);
  const skillMd = skillBytes.toString("utf8").replace(/\r\n/g, "\n");
  const rubricsMd = fs.readFileSync(RUBRICS_MD_PATH, "utf8").replace(/\r\n/g, "\n");

  // 1. profile_ops.mjs uses ONLY node: built-ins and ZERO network modules / fetch
  const importMatches = [...cliSource.matchAll(/^\s*import\s+.+?\s+from\s+["']([^"']+)["'];?$/gm)];
  assert.ok(importMatches.length > 0, "profile_ops.mjs must use ESM imports");
  const forbiddenNetModules = new Set([
    "http",
    "https",
    "net",
    "tls",
    "dns",
    "dgram",
    "http2",
    "node:http",
    "node:https",
    "node:net",
    "node:tls",
    "node:dns",
    "node:dgram",
    "node:http2",
  ]);
  for (const [, specifier] of importMatches) {
    assert.ok(
      specifier.startsWith("node:"),
      `Third-party import forbidden in profile_ops.mjs: ${specifier}`
    );
    assert.equal(
      forbiddenNetModules.has(specifier),
      false,
      `Network import forbidden in profile_ops.mjs: ${specifier}`
    );
  }
  assert.equal(
    /\bfetch\s*\(/.test(cliSource),
    false,
    "fetch() call forbidden in profile_ops.mjs"
  );

  // 2. Zero em dashes (\u2014) or en dashes (\u2013) in SKILL.md, references/rubrics.md, and scripts/profile_ops.mjs
  for (const [label, content] of [
    ["SKILL.md", skillMd],
    ["references/rubrics.md", rubricsMd],
    ["scripts/profile_ops.mjs", cliSource],
  ]) {
    assert.equal(
      content.includes("\u2014"),
      false,
      `${label} must contain zero em dashes (U+2014)`
    );
    assert.equal(
      content.includes("\u2013"),
      false,
      `${label} must contain zero en dashes (U+2013)`
    );
  }

  // 3. SKILL.md <= 4096 bytes & valid quoted YAML frontmatter (Windows CRLF-safe)
  assert.ok(
    skillBytes.byteLength <= 4096,
    `SKILL.md exceeds 4096 bytes: ${skillBytes.byteLength} bytes`
  );
  const fm = skillMd.match(/^---\n([\s\S]*?)\n---\n/);
  assert.ok(fm, "SKILL.md missing valid YAML frontmatter");
  assert.match(fm[1], /^name:\s*teach-me-anything\s*$/m);
  assert.match(fm[1], /^description:\s*".+"\s*$/m);
  assert.match(fm[1], /^version:\s*1\.1\.1\s*$/m);

  // 4. Zero Tier-2/Tier-3 private leaks (claims-blocklist.json hygiene)
  const privateLeakPatterns = [
    /\bproject-2027\b/i,
    /\bP27-(?:\d+|\*)\b/,
    /(?<![0-9A-Za-z])\$131(?:\.00)?(?![0-9])/,
    /(?<![0-9A-Za-z])\$4,869(?:\.00)?(?![0-9])/,
    /\bHypnotic Assembly\b/i,
    /\bjason-operator-protocol\b/i,
    /\bjsearsy\b/i,
  ];
  for (const [label, content] of [
    ["SKILL.md", skillMd],
    ["references/rubrics.md", rubricsMd],
    ["scripts/profile_ops.mjs", cliSource],
  ]) {
    for (const re of privateLeakPatterns) {
      assert.equal(
        re.test(content),
        false,
        `Tier-2/Tier-3 leak pattern ${re} matched in ${label}`
      );
    }
  }

  // 5. All epistemic labels, freshness tags, CCO guardrails & fallback present in SKILL.md
  for (const requiredToken of [
    "Understand This Change / Codebase",
    "[Verified in Code]",
    "[Inferred Intent]",
    "[Primary Source]",
    "[Unverified Model Knowledge]",
    "[Freshness:",
    "Educational overview only.",
    "not legal, tax, medical, financial",
    "Copyright & GPL Hygiene",
    "Anti-Surveillance Employee Privacy Wall",
    "Node.js >= 20 not detected; running in ephemeral pure-SKILL.md mode with zero disk writes.",
    "Save",
    "Skip",
    "Reset",
  ]) {
    assert.ok(
      skillMd.includes(requiredToken),
      `SKILL.md missing required token: ${requiredToken}`
    );
  }
});

test("AT-11: End-to-End Cold-Start Learner Session & Pedagogy Contract Verification", () => {
  const skillMd = fs.readFileSync(SKILL_MD_PATH, "utf8").replace(/\r\n/g, "\n");
  const rubricsMd = fs.readFileSync(RUBRICS_MD_PATH, "utf8").replace(/\r\n/g, "\n");

  // Verify core cold-start pedagogy invariants in SKILL.md & rubrics.md
  assert.match(skillMd, /45-Second 3-to-4-Click Calibration/i);
  assert.match(skillMd, /3-to-5-Node Mastery Map/i);
  assert.match(skillMd, /Node 1 ONLY Upfront/i);
  assert.match(skillMd, /<=\s*150\s*words/i);
  assert.match(skillMd, /1-Question "I Already Know This" Test-Out/i);
  assert.match(rubricsMd, /L1: Predict-the-Output/i);
  assert.match(rubricsMd, /L2: Feynman 1-to-2-Sentence Explain-Back/i);
  assert.match(rubricsMd, /3 Concrete Rubric Criteria/i);
  assert.match(rubricsMd, /L3: Applied Repo Trace or Proof/i);

  // Full cold-start CLI lifecycle simulation in isolated workspace
  const tmpDir = makeTempDir("tma-at11-");
  const globalPath = path.join(tmpDir, "config", "preferences.json");
  const repoDir = path.join(tmpDir, "sample-repo");
  fs.mkdirSync(repoDir, { recursive: true });
  initGitRepo(repoDir);

  try {
    // Step 1: Cold-start read returns clean defaults with zero writes
    const r0 = runCli(["read", "--global", globalPath, "--repo", repoDir]);
    assert.equal(r0.status, 0);
    assert.equal(r0.stdoutJson.meta.globalExists, false);
    assert.equal(r0.stdoutJson.meta.repoExists, false);

    // Step 2: After calibration + consent, save global preferences
    const g1 = runCli([
      "write-global",
      "--global",
      globalPath,
      "--json",
      JSON.stringify({
        modality: "visual",
        pace: "standard",
        anchors: ["typescript", "git"],
      }),
      "--confirm",
    ]);
    assert.equal(g1.status, 0);

    // Step 3: Pass Node 1 L1 checkpoint -> level 1 (+1d)
    const n1 = runCli([
      "write-repo",
      "--repo",
      repoDir,
      "--json",
      JSON.stringify({
        topic: "node-1-architecture",
        level: 1,
        lastVerifiedISO: "2026-12-27T12:00:00.000Z",
        gapHint: "Trace fallback path when cache misses",
      }),
      "--confirm",
    ]);
    assert.equal(n1.status, 0);
    assert.equal(
      n1.stdoutJson.profile.topics["node-1-architecture"].nextReviewISO,
      "2026-12-28T12:00:00.000Z"
    );

    // Step 4: Pass Node 2 1-Q Test-Out -> direct promotion to level 3 (+14d)
    const n2 = runCli([
      "write-repo",
      "--repo",
      repoDir,
      "--json",
      JSON.stringify({
        topic: "node-2-auth-invariants",
        level: 3,
        lastVerifiedISO: "2026-12-27T12:00:00.000Z",
      }),
      "--confirm",
    ]);
    assert.equal(n2.status, 0);
    assert.equal(
      n2.stdoutJson.profile.topics["node-2-auth-invariants"].nextReviewISO,
      "2027-01-10T12:00:00.000Z"
    );

    // Step 5: Next day due check returns Node 1 only, excluding tested-out Node 2
    const dueNextDay = runCli([
      "due",
      "--repo",
      repoDir,
      "--now",
      "2026-12-28T12:00:00.000Z",
    ]);
    assert.equal(dueNextDay.status, 0);
    assert.equal(dueNextDay.stdoutJson.dueCount, 1);
    assert.equal(dueNextDay.stdoutJson.due[0].topic, "node-1-architecture");

    // Step 6: Validate both files offline
    assert.equal(
      runCli(["validate", "--file", globalPath, "--kind", "global"]).status,
      0
    );
    assert.equal(
      runCli([
        "validate",
        "--file",
        path.join(repoDir, ".harness", "learner-profile.local.json"),
        "--kind",
        "repo",
      ]).status,
      0
    );

    // Step 7: 1-command wipe cleans all local state
    const wipeAll = runCli([
      "wipe",
      "--global",
      globalPath,
      "--repo",
      repoDir,
      "--scope",
      "all",
      "--confirm",
    ]);
    assert.equal(wipeAll.status, 0);
    assert.equal(fs.existsSync(globalPath), false);
    assert.equal(
      fs.existsSync(
        path.join(repoDir, ".harness", "learner-profile.local.json")
      ),
      false
    );
  } finally {
    cleanupTempDir(tmpDir);
  }
});

test("AT-12: init-gitignore Without --confirm Exits 2 and Leaves .gitignore Untouched", () => {
  const freshRepo = makeTempDir("tma-at12-fresh-");
  const existingRepo = makeTempDir("tma-at12-existing-");
  try {
    initGitRepo(freshRepo);
    initGitRepo(existingRepo);

    // 1. Fresh repo with no .gitignore: init-gitignore without --confirm exits 2 and creates nothing
    const resFresh = runCli(["init-gitignore", "--repo", freshRepo]);
    assert.equal(resFresh.status, 2);
    assert.equal(resFresh.stderrJson.code, "CONSENT_REQUIRED");
    assert.equal(
      fs.existsSync(path.join(freshRepo, ".gitignore")),
      false,
      ".gitignore must not be created without --confirm"
    );

    // 2. Existing .gitignore: init-gitignore without --confirm exits 2 and leaves bytes identical
    const giPath = path.join(existingRepo, ".gitignore");
    const originalContent = "node_modules/\ndist/\n";
    fs.writeFileSync(giPath, originalContent, "utf8");

    const resExisting = runCli(["init-gitignore", "--repo", existingRepo]);
    assert.equal(resExisting.status, 2);
    assert.equal(resExisting.stderrJson.code, "CONSENT_REQUIRED");
    assert.equal(
      fs.readFileSync(giPath, "utf8"),
      originalContent,
      "existing .gitignore must remain byte-identical without --confirm"
    );

    // 3. Passing --confirm succeeds cleanly
    const resConfirmed = runCli([
      "init-gitignore",
      "--repo",
      existingRepo,
      "--confirm",
    ]);
    assert.equal(resConfirmed.status, 0, resConfirmed.stderr);
    assert.equal(resConfirmed.stdoutJson.ok, true);
    assert.equal(resConfirmed.stdoutJson.added, true);
    assert.match(
      fs.readFileSync(giPath, "utf8").replace(/\r\n/g, "\n"),
      /^\.harness\/learner-profile\.local\.json$/m
    );
  } finally {
    cleanupTempDir(freshRepo);
    cleanupTempDir(existingRepo);
  }
});

test("AT-13: --confirm=false and --confirm=0 Exit 2 (CONSENT_REQUIRED) With 0 Bytes Modified Across All Mutating Commands", () => {
  const tmpDir = makeTempDir("tma-at13-");
  const globalPath = path.join(tmpDir, "config", "preferences.json");
  const repoDir = path.join(tmpDir, "repo");
  fs.mkdirSync(repoDir, { recursive: true });
  initGitRepo(repoDir);

  try {
    const falsyConfirmFlags = [
      "--confirm=false",
      "--confirm=0",
      "--confirm=no",
      "--confirm=off",
      "--confirm=",
    ];

    // 1. write-global, write-repo, and init-gitignore with falsy --confirm=<val> must exit 2 (CONSENT_REQUIRED) with 0 bytes written
    for (const flag of falsyConfirmFlags) {
      const wg = runCli([
        "write-global",
        "--global",
        globalPath,
        "--json",
        JSON.stringify({ modality: "visual", pace: "standard", anchors: ["sql"] }),
        flag,
      ]);
      assert.equal(wg.status, 2, `write-global ${flag} must exit 2`);
      assert.equal(wg.stderrJson.code, "CONSENT_REQUIRED");
      assert.equal(fs.existsSync(globalPath), false);

      const wr = runCli([
        "write-repo",
        "--repo",
        repoDir,
        "--topic",
        "consent-check",
        "--level",
        "1",
        flag,
      ]);
      assert.equal(wr.status, 2, `write-repo ${flag} must exit 2`);
      assert.equal(wr.stderrJson.code, "CONSENT_REQUIRED");
      assert.equal(fs.existsSync(path.join(repoDir, ".harness")), false);
      assert.equal(fs.existsSync(path.join(repoDir, ".gitignore")), false);

      const gi = runCli(["init-gitignore", "--repo", repoDir, flag]);
      assert.equal(gi.status, 2, `init-gitignore ${flag} must exit 2`);
      assert.equal(gi.stderrJson.code, "CONSENT_REQUIRED");
      assert.equal(fs.existsSync(path.join(repoDir, ".gitignore")), false);
    }

    // Invalid boolean value (e.g., --confirm=maybe) is also rejected cleanly with exit 2 and 0 writes
    const invalidConfirm = runCli([
      "write-global",
      "--global",
      globalPath,
      "--modality",
      "visual",
      "--confirm=maybe",
    ]);
    assert.equal(invalidConfirm.status, 2);
    assert.equal(fs.existsSync(globalPath), false);

    // 2. --confirm=true and bare --confirm succeed across write-global, init-gitignore, and write-repo
    const giOk = runCli(["init-gitignore", "--repo", repoDir, "--confirm=true"]);
    assert.equal(giOk.status, 0, giOk.stderr);
    assert.equal(giOk.stdoutJson.ok, true);

    const wgOk = runCli([
      "write-global",
      "--global",
      globalPath,
      "--json",
      JSON.stringify({ modality: "visual", pace: "fast", anchors: ["rust"] }),
      "--confirm=true",
    ]);
    assert.equal(wgOk.status, 0, wgOk.stderr);
    assert.equal(fs.existsSync(globalPath), true);

    const wrOk = runCli([
      "write-repo",
      "--repo",
      repoDir,
      "--topic",
      "consent-check",
      "--level",
      "2",
      "--confirm",
    ]);
    assert.equal(wrOk.status, 0, wrOk.stderr);
    const repoProfilePath = path.join(repoDir, ".harness", "learner-profile.local.json");
    assert.equal(fs.existsSync(repoProfilePath), true);

    const globalBytesBefore = fs.readFileSync(globalPath, "utf8");
    const repoBytesBefore = fs.readFileSync(repoProfilePath, "utf8");
    const giBytesBefore = fs.readFileSync(path.join(repoDir, ".gitignore"), "utf8");

    // 3. wipe with --confirm=false and --confirm=0 must exit 2 (CONSENT_REQUIRED) and leave files byte-identical
    for (const flag of ["--confirm=false", "--confirm=0"]) {
      const wipeBlocked = runCli([
        "wipe",
        "--global",
        globalPath,
        "--repo",
        repoDir,
        "--scope",
        "all",
        flag,
      ]);
      assert.equal(wipeBlocked.status, 2, `wipe ${flag} must exit 2`);
      assert.equal(wipeBlocked.stderrJson.code, "CONSENT_REQUIRED");
      assert.equal(fs.readFileSync(globalPath, "utf8"), globalBytesBefore);
      assert.equal(fs.readFileSync(repoProfilePath, "utf8"), repoBytesBefore);
      assert.equal(fs.readFileSync(path.join(repoDir, ".gitignore"), "utf8"), giBytesBefore);
    }

    // 4. wipe with --confirm=true succeeds
    const wipeOk = runCli([
      "wipe",
      "--global",
      globalPath,
      "--repo",
      repoDir,
      "--scope",
      "all",
      "--confirm=true",
    ]);
    assert.equal(wipeOk.status, 0, wipeOk.stderr);
    assert.equal(fs.existsSync(globalPath), false);
    assert.equal(fs.existsSync(repoProfilePath), false);
  } finally {
    cleanupTempDir(tmpDir);
  }
});

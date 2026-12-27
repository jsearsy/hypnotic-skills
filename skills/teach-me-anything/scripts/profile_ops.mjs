#!/usr/bin/env node
/**
 * profile_ops.mjs - Zero-dependency local profile manager for teach-me-anything.
 *
 * Security & privacy invariants:
 * - Zero external dependencies, zero network imports, 100% offline.
 * - Strict two-layer separation:
 *     Layer A (Global): modality, pace, broad tech anchors only (zero repo data).
 *     Layer B (Repo):   auto-gitignored .harness/learner-profile.local.json only.
 * - Explicit --confirm consent gate (exit 2) before any write or wipe.
 * - Deterministic Secret Firewall, strict schema allowlist, 4096-byte cap,
 *   40-topic cap, 0600 atomic writes, and 0d/1d/4d/14d spaced-repetition math.
 *
 * Exit codes:
 *   0 - Success
 *   1 - Validation, Secret Firewall, gitignore, cap, schema, or IO error
 *   2 - Missing --confirm consent gate (CONSENT_REQUIRED)
 */

import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import process from "node:process";

export const GLOBAL_SCHEMA_VERSION = "teach-me-anything.global.v1";
export const REPO_SCHEMA_VERSION = "teach-me-anything.repo.v1";
export const PROFILE_REL_PATH = ".harness/learner-profile.local.json";

export const MAX_BYTES = 4096;
export const MAX_TOPICS = 40;
export const MAX_ANCHORS = 10;
export const MAX_GAP_HINT_CHARS = 120;

export const EXIT_OK = 0;
export const EXIT_ERROR = 1;
export const EXIT_CONSENT = 2;

export const VALID_MODALITIES = new Set([
  "visual",
  "code-first",
  "analogy",
  "socratic",
  "mixed",
]);

export const VALID_PACES = new Set(["fast", "standard", "thorough"]);

export const REVIEW_DAYS_BY_LEVEL = Object.freeze({
  0: 0,
  1: 1,
  2: 4,
  3: 14,
});

const ANCHOR_REGEX = /^[a-z0-9][a-z0-9.+#-]{0,31}$/;
const TOPIC_SLUG_REGEX = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const ISO_UTC_REGEX = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;

const ALLOWED_GLOBAL_KEYS = new Set([
  "schemaVersion",
  "updatedAtISO",
  "modality",
  "pace",
  "anchors",
]);

const REPO_KEYS_FORBIDDEN_IN_GLOBAL = new Set([
  "repo",
  "repoPath",
  "repository",
  "topics",
  "files",
  "file",
  "path",
  "paths",
  "symbols",
  "workspace",
  "cwd",
  "project",
  "org",
  "orgId",
  "branch",
  "commit",
]);

const ALLOWED_REPO_TOP_KEYS = new Set([
  "schemaVersion",
  "updatedAtISO",
  "topics",
]);

const ALLOWED_TOPIC_KEYS = new Set([
  "level",
  "lastVerifiedISO",
  "nextReviewISO",
  "gapHint",
]);

const SECRET_RULES = [
  { id: "GITHUB_TOKEN", re: /\bgh[pousr]_[A-Za-z0-9_]{10,}\b/ },
  { id: "GITHUB_PAT", re: /\bgithub_pat_[A-Za-z0-9_]{10,}\b/ },
  { id: "STRIPE_KEY", re: /\bsk_(?:live|test)_[A-Za-z0-9]{8,}\b/ },
  { id: "AI_API_KEY", re: /\bsk-(?:ant|proj)-[A-Za-z0-9_-]{8,}\b/ },
  { id: "AWS_ACCESS_KEY", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: "GOOGLE_API_KEY", re: /\bAIza[0-9A-Za-z_-]{20,}\b/ },
  { id: "SLACK_TOKEN", re: /\bxox[baprs]-[A-Za-z0-9-]{8,}\b/ },
  { id: "PRIVATE_KEY_HEADER", re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { id: "BEARER_TOKEN", re: /\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*/i },
  { id: "JWT_TOKEN", re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b/ },
  {
    id: "SENSITIVE_ENV_VAR",
    re: /\b(?:APIFY_TOKEN|FORGE_API_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|AWS_SECRET_ACCESS_KEY)\b/,
  },
  {
    id: "DENIED_DOTENV",
    re: /(?:^|[\s"'`(\/\\])\.env(?:\.[A-Za-z0-9_-]+)?(?=$|[\s"'`)\/\\,:;])/i,
  },
  { id: "DENIED_BUDGET_LEDGER", re: /\bbudget_ledger\.json\b/i },
  { id: "DENIED_OPERATOR_LOCAL", re: /\boperator\.local\.json\b/i },
  {
    id: "DENIED_CREDENTIAL_FILE",
    re: /(?:^|[\s"'`(\/\\])(?:\.npmrc|\.netrc|id_rsa(?:\.pub)?)\b/i,
  },
  { id: "DENIED_SECRETS_DIR", re: /(?:\/|\\)secrets(?:\/|\\|$)/i },
  {
    id: "DENIED_KEY_FILE",
    re: /(?:^|[\s"'`(\/\\])(?:[A-Za-z0-9_.-]+\.pem|(?:id_rsa|private|tls|ssl|cert|server|client|ssh)[A-Za-z0-9_.-]*\.key)(?=$|[\s"'`),:;])/i,
  },
  { id: "DENIED_HOME_CREDS", re: /~?\/?\.(?:aws|ssh)(?:\/|\\)/i },
  { id: "PII_SSN", re: /\b\d{3}-\d{2}-\d{4}\b/ },
  {
    id: "PII_EMAIL",
    re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/,
  },
];

function isPlainObject(value) {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.getPrototypeOf(value) === Object.prototype
  );
}

export function resolveGlobalPath(overridePath) {
  if (overridePath) {
    return path.resolve(overridePath);
  }
  if (process.platform === "win32" && process.env.APPDATA) {
    return path.join(process.env.APPDATA, "teach-me-anything", "preferences.json");
  }
  if (process.env.XDG_CONFIG_HOME) {
    return path.join(
      process.env.XDG_CONFIG_HOME,
      "teach-me-anything",
      "preferences.json"
    );
  }
  return path.join(
    os.homedir(),
    ".config",
    "teach-me-anything",
    "preferences.json"
  );
}

export function resolveRepoProfilePath(repoDir) {
  return path.join(path.resolve(repoDir), ".harness", "learner-profile.local.json");
}

export function isValidUtcIso(str) {
  if (typeof str !== "string" || !ISO_UTC_REGEX.test(str)) {
    return false;
  }
  const ms = Date.parse(str);
  if (Number.isNaN(ms)) {
    return false;
  }
  const roundTrip = new Date(ms).toISOString();
  if (str.includes(".")) {
    return roundTrip === str;
  }
  return roundTrip.replace(/\.000Z$/, "Z") === str;
}

export function computeNextReviewISO(lastVerifiedISO, level) {
  if (!Number.isInteger(level) || REVIEW_DAYS_BY_LEVEL[level] === undefined) {
    throw new Error(`Invalid mastery level: ${level}`);
  }
  if (!isValidUtcIso(lastVerifiedISO)) {
    throw new Error(`Invalid UTC ISO-8601 timestamp: ${lastVerifiedISO}`);
  }
  const days = REVIEW_DAYS_BY_LEVEL[level];
  const baseMs = Date.parse(lastVerifiedISO);
  const nextIso = new Date(baseMs + days * 24 * 60 * 60 * 1000).toISOString();
  if (!lastVerifiedISO.includes(".")) {
    return nextIso.replace(/\.000Z$/, "Z");
  }
  return nextIso;
}

export function scanSecretsInString(text, fieldPath, violations) {
  if (typeof text !== "string") return;
  for (const rule of SECRET_RULES) {
    if (rule.re.test(text)) {
      violations.push({
        code: "SECRET_FIREWALL",
        rule: rule.id,
        field: fieldPath,
        message: `Blocked sensitive pattern (${rule.id}) in ${fieldPath}.`,
      });
    }
  }
}

export function scanSecretsRecursive(value, fieldPath, violations) {
  if (typeof value === "string") {
    scanSecretsInString(value, fieldPath, violations);
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      scanSecretsRecursive(value[i], `${fieldPath}[${i}]`, violations);
    }
    return;
  }
  if (value && typeof value === "object") {
    for (const [key, val] of Object.entries(value)) {
      scanSecretsInString(key, `${fieldPath}.${key}`, violations);
      scanSecretsRecursive(val, `${fieldPath}.${key}`, violations);
    }
  }
}

function isRepoLikeAnchor(anchor, repoBasename) {
  if (typeof anchor !== "string") return false;
  const lower = anchor.toLowerCase();
  if (
    anchor.includes("/") ||
    anchor.includes("\\") ||
    anchor.includes("..") ||
    anchor.includes("://") ||
    lower.includes("github.com") ||
    lower.includes("gitlab.com") ||
    lower.includes("bitbucket.org") ||
    lower.startsWith("git@") ||
    lower.startsWith("file:") ||
    lower.endsWith(".git") ||
    /^[a-z]:/i.test(anchor)
  ) {
    return true;
  }
  if (repoBasename && lower === repoBasename.toLowerCase()) {
    return true;
  }
  return false;
}

export function serializeWithinCap(payload) {
  const pretty = `${JSON.stringify(payload, null, 2)}\n`;
  if (Buffer.byteLength(pretty, "utf8") <= MAX_BYTES) {
    return pretty;
  }
  return `${JSON.stringify(payload)}\n`;
}

export function validateGlobalPayload(payload, options = {}) {
  const violations = [];
  const repoBasename = options.repoDir
    ? path.basename(path.resolve(options.repoDir))
    : null;

  if (!isPlainObject(payload)) {
    violations.push({
      code: "SCHEMA_INVALID_VALUE",
      field: "$",
      message: "Global preferences must be a JSON object.",
    });
    return violations;
  }

  for (const key of Object.keys(payload)) {
    if (!ALLOWED_GLOBAL_KEYS.has(key)) {
      if (REPO_KEYS_FORBIDDEN_IN_GLOBAL.has(key)) {
        violations.push({
          code: "REPO_DATA_IN_GLOBAL",
          field: key,
          message: `Repository-scoped field "${key}" is forbidden in global preferences.`,
        });
      } else {
        violations.push({
          code: "SCHEMA_UNKNOWN_FIELD",
          field: key,
          message: `Unknown or forbidden field "${key}" in global preferences.`,
        });
      }
    }
  }

  if (payload.schemaVersion !== GLOBAL_SCHEMA_VERSION) {
    violations.push({
      code: "SCHEMA_INVALID_VALUE",
      field: "schemaVersion",
      message: `schemaVersion must equal "${GLOBAL_SCHEMA_VERSION}".`,
    });
  }

  if (!isValidUtcIso(payload.updatedAtISO)) {
    violations.push({
      code: "SCHEMA_INVALID_VALUE",
      field: "updatedAtISO",
      message: "updatedAtISO must be a valid UTC ISO-8601 timestamp.",
    });
  }

  if (!VALID_MODALITIES.has(payload.modality)) {
    violations.push({
      code: "SCHEMA_INVALID_VALUE",
      field: "modality",
      message: `modality must be one of: ${Array.from(VALID_MODALITIES).join(", ")}.`,
    });
  }

  if (!VALID_PACES.has(payload.pace)) {
    violations.push({
      code: "SCHEMA_INVALID_VALUE",
      field: "pace",
      message: `pace must be one of: ${Array.from(VALID_PACES).join(", ")}.`,
    });
  }

  if (!Array.isArray(payload.anchors)) {
    violations.push({
      code: "SCHEMA_INVALID_VALUE",
      field: "anchors",
      message: "anchors must be an array of 0 to 10 strings.",
    });
  } else {
    if (payload.anchors.length > MAX_ANCHORS) {
      violations.push({
        code: "SCHEMA_INVALID_VALUE",
        field: "anchors",
        message: `anchors cannot exceed ${MAX_ANCHORS} items.`,
      });
    }
    for (let i = 0; i < payload.anchors.length; i += 1) {
      const item = payload.anchors[i];
      const field = `anchors[${i}]`;
      if (typeof item !== "string") {
        violations.push({
          code: "SCHEMA_INVALID_VALUE",
          field,
          message: "Each anchor must be a string.",
        });
        continue;
      }
      const secretViolations = [];
      scanSecretsInString(item, field, secretViolations);
      const nonEmailSecrets = secretViolations.filter(
        (v) => v.rule !== "PII_EMAIL"
      );
      if (nonEmailSecrets.length > 0) {
        violations.push(...nonEmailSecrets);
        continue;
      }
      if (isRepoLikeAnchor(item, repoBasename)) {
        violations.push({
          code: "REPO_DATA_IN_GLOBAL",
          field,
          message: `Anchor "${item}" looks like a repo path, URL, or repo name and is forbidden in global scope.`,
        });
        continue;
      }
      if (secretViolations.length > 0) {
        violations.push(...secretViolations);
        continue;
      }
      if (!ANCHOR_REGEX.test(item)) {
        violations.push({
          code: "SCHEMA_INVALID_VALUE",
          field,
          message: `Anchor "${item}" must match ${ANCHOR_REGEX.source}.`,
        });
      }
    }
  }

  // Scan all other values for secrets as defense-in-depth.
  for (const [k, v] of Object.entries(payload)) {
    if (k !== "anchors") {
      scanSecretsRecursive(v, k, violations);
    }
  }

  const rawBytes =
    typeof options.rawBytes === "number"
      ? options.rawBytes
      : Buffer.byteLength(serializeWithinCap(payload), "utf8");
  if (rawBytes > MAX_BYTES) {
    violations.push({
      code: "SIZE_CAP_EXCEEDED",
      field: "$",
      message: `Payload size (${rawBytes} bytes) exceeds ${MAX_BYTES}-byte hard ceiling.`,
    });
  }

  return violations;
}

export function validateRepoPayload(payload, options = {}) {
  const violations = [];

  if (!isPlainObject(payload)) {
    violations.push({
      code: "SCHEMA_INVALID_VALUE",
      field: "$",
      message: "Repo profile must be a JSON object.",
    });
    return violations;
  }

  for (const key of Object.keys(payload)) {
    if (!ALLOWED_REPO_TOP_KEYS.has(key)) {
      violations.push({
        code: "SCHEMA_UNKNOWN_FIELD",
        field: key,
        message: `Unknown or forbidden top-level field "${key}" in repo profile.`,
      });
    }
  }

  if (payload.schemaVersion !== REPO_SCHEMA_VERSION) {
    violations.push({
      code: "SCHEMA_INVALID_VALUE",
      field: "schemaVersion",
      message: `schemaVersion must equal "${REPO_SCHEMA_VERSION}".`,
    });
  }

  if (!isValidUtcIso(payload.updatedAtISO)) {
    violations.push({
      code: "SCHEMA_INVALID_VALUE",
      field: "updatedAtISO",
      message: "updatedAtISO must be a valid UTC ISO-8601 timestamp.",
    });
  }

  if (!isPlainObject(payload.topics)) {
    violations.push({
      code: "SCHEMA_INVALID_VALUE",
      field: "topics",
      message: "topics must be a JSON object mapping topic slugs to entries.",
    });
  } else {
    const entries = Object.entries(payload.topics);
    if (entries.length > MAX_TOPICS) {
      violations.push({
        code: "TOPIC_CAP_EXCEEDED",
        field: "topics",
        message: `Topic count (${entries.length}) exceeds maximum of ${MAX_TOPICS}.`,
      });
    }

    for (const [slug, entry] of entries) {
      const topicField = `topics.${slug}`;
      const beforeSlugSecrets = violations.length;
      scanSecretsInString(slug, topicField, violations);
      if (violations.length === beforeSlugSecrets && !TOPIC_SLUG_REGEX.test(slug)) {
        violations.push({
          code: "SCHEMA_INVALID_VALUE",
          field: topicField,
          message: `Topic slug "${slug}" must match ${TOPIC_SLUG_REGEX.source}.`,
        });
      }

      if (!isPlainObject(entry)) {
        violations.push({
          code: "SCHEMA_INVALID_VALUE",
          field: topicField,
          message: "Topic entry must be a JSON object.",
        });
        continue;
      }

      for (const fieldKey of Object.keys(entry)) {
        if (!ALLOWED_TOPIC_KEYS.has(fieldKey)) {
          violations.push({
            code: "SCHEMA_UNKNOWN_FIELD",
            field: `${topicField}.${fieldKey}`,
            message: `Unknown or forbidden topic field "${fieldKey}".`,
          });
        }
      }

      const validLevel =
        Number.isInteger(entry.level) && entry.level >= 0 && entry.level <= 3;
      if (!validLevel) {
        violations.push({
          code: "SCHEMA_INVALID_VALUE",
          field: `${topicField}.level`,
          message: "level must be an integer 0, 1, 2, or 3.",
        });
      }

      const validLast = isValidUtcIso(entry.lastVerifiedISO);
      if (!validLast) {
        violations.push({
          code: "SCHEMA_INVALID_VALUE",
          field: `${topicField}.lastVerifiedISO`,
          message: "lastVerifiedISO must be a valid UTC ISO-8601 timestamp.",
        });
      }

      const validNext = isValidUtcIso(entry.nextReviewISO);
      if (!validNext) {
        violations.push({
          code: "SCHEMA_INVALID_VALUE",
          field: `${topicField}.nextReviewISO`,
          message: "nextReviewISO must be a valid UTC ISO-8601 timestamp.",
        });
      } else if (validLevel && validLast) {
        const expectedIso = computeNextReviewISO(
          entry.lastVerifiedISO,
          entry.level
        );
        if (Date.parse(entry.nextReviewISO) !== Date.parse(expectedIso)) {
          violations.push({
            code: "SCHEMA_INVALID_VALUE",
            field: `${topicField}.nextReviewISO`,
            message: `nextReviewISO must match deterministic schedule (${expectedIso}) for level ${entry.level}.`,
          });
        }
      }

      if (entry.gapHint !== undefined) {
        if (typeof entry.gapHint !== "string") {
          violations.push({
            code: "SCHEMA_INVALID_VALUE",
            field: `${topicField}.gapHint`,
            message: "gapHint must be a string.",
          });
        } else {
          if (entry.gapHint.length > MAX_GAP_HINT_CHARS) {
            violations.push({
              code: "SCHEMA_INVALID_VALUE",
              field: `${topicField}.gapHint`,
              message: `gapHint exceeds ${MAX_GAP_HINT_CHARS} characters.`,
            });
          }
          if (/[\r\n]/.test(entry.gapHint)) {
            violations.push({
              code: "SCHEMA_INVALID_VALUE",
              field: `${topicField}.gapHint`,
              message: "gapHint must be a single line (no newlines).",
            });
          }
          scanSecretsInString(entry.gapHint, `${topicField}.gapHint`, violations);
        }
      }

      // Defense-in-depth scan on any unknown nested values
      for (const [k, v] of Object.entries(entry)) {
        if (!ALLOWED_TOPIC_KEYS.has(k)) {
          scanSecretsRecursive(v, `${topicField}.${k}`, violations);
        }
      }
    }
  }

  const rawBytes =
    typeof options.rawBytes === "number"
      ? options.rawBytes
      : Buffer.byteLength(serializeWithinCap(payload), "utf8");
  if (rawBytes > MAX_BYTES) {
    violations.push({
      code: "SIZE_CAP_EXCEEDED",
      field: "$",
      message: `Payload size (${rawBytes} bytes) exceeds ${MAX_BYTES}-byte hard ceiling.`,
    });
  }

  return violations;
}

function checkGitWorktree(repoRoot) {
  const res = spawnSync("git", ["rev-parse", "--is-inside-work-tree"], {
    cwd: repoRoot,
    encoding: "utf8",
  });
  return res.status === 0 && res.stdout.trim() === "true";
}

function checkGitIgnored(repoRoot) {
  const res = spawnSync("git", ["check-ignore", "-q", PROFILE_REL_PATH], {
    cwd: repoRoot,
    encoding: "utf8",
  });
  return res.status === 0;
}

function hasGitignoreEntry(content) {
  const lines = content.split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (
      line === PROFILE_REL_PATH ||
      line === `/${PROFILE_REL_PATH}`
    ) {
      return true;
    }
  }
  return false;
}

export function ensureGitignore(repoDir) {
  const repoRoot = path.resolve(repoDir);
  if (!fs.existsSync(repoRoot) || !fs.statSync(repoRoot).isDirectory()) {
    return {
      ok: false,
      code: "IO_ERROR",
      message: `Repository directory does not exist: ${repoRoot}`,
    };
  }

  const isGit = checkGitWorktree(repoRoot);
  const gitignorePath = path.join(repoRoot, ".gitignore");
  const alreadyIgnoredByGit = isGit ? checkGitIgnored(repoRoot) : false;

  let existingContent = "";
  let fileExists = false;
  if (fs.existsSync(gitignorePath)) {
    fileExists = true;
    try {
      existingContent = fs.readFileSync(gitignorePath, "utf8");
    } catch (err) {
      return {
        ok: false,
        code: "GITIGNORE_FAILED",
        message: `Unable to read .gitignore: ${err.message}`,
      };
    }
  }

  let added = false;
  if (!hasGitignoreEntry(existingContent) && !alreadyIgnoredByGit) {
    const eol = existingContent.includes("\r\n") ? "\r\n" : "\n";
    let nextContent;
    if (!fileExists || existingContent.length === 0) {
      nextContent = `${PROFILE_REL_PATH}${eol}`;
    } else if (existingContent.endsWith("\n")) {
      nextContent = `${existingContent}${PROFILE_REL_PATH}${eol}`;
    } else {
      nextContent = `${existingContent}${eol}${PROFILE_REL_PATH}${eol}`;
    }
    try {
      fs.writeFileSync(gitignorePath, nextContent, "utf8");
      added = true;
    } catch (err) {
      return {
        ok: false,
        code: "GITIGNORE_FAILED",
        message: `Failed to update ${gitignorePath}: ${err.message}`,
      };
    }
  }

  const ignored = isGit ? checkGitIgnored(repoRoot) : "not-git";
  if (isGit && ignored !== true) {
    return {
      ok: false,
      code: "GITIGNORE_FAILED",
      message: `git check-ignore verification failed for ${PROFILE_REL_PATH}. Check negation rules in .gitignore.`,
    };
  }

  return {
    ok: true,
    repoRoot,
    gitignorePath,
    added,
    isGit,
    ignored,
  };
}

export function atomicWriteFile0600(targetPath, content) {
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmpPath = path.join(
    dir,
    `.${path.basename(targetPath)}.tmp.${process.pid}.${Date.now()}.${Math.random()
      .toString(16)
      .slice(2)}`
  );
  try {
    fs.writeFileSync(tmpPath, content, { encoding: "utf8", mode: 0o600 });
    try {
      fs.chmodSync(tmpPath, 0o600);
    } catch {
      // Ignore POSIX chmod errors on platforms without POSIX mode bits.
    }
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    try {
      fs.rmSync(tmpPath, { force: true });
    } catch {
      // Best-effort cleanup of temp file.
    }
    throw err;
  }
}

function readJsonFileIfExists(filePath) {
  if (!fs.existsSync(filePath)) {
    return { exists: false, raw: null, data: null, bytes: 0 };
  }
  const raw = fs.readFileSync(filePath, "utf8");
  const bytes = Buffer.byteLength(raw, "utf8");
  const data = JSON.parse(raw);
  return { exists: true, raw, data, bytes };
}

function defaultGlobalPrefs() {
  return {
    schemaVersion: GLOBAL_SCHEMA_VERSION,
    updatedAtISO: null,
    modality: "visual",
    pace: "standard",
    anchors: [],
  };
}

function defaultRepoProfile() {
  return {
    schemaVersion: REPO_SCHEMA_VERSION,
    updatedAtISO: null,
    topics: {},
  };
}

function evictTopicsToFit(profile, protectedSlugs) {
  const evicted = [];
  const topics = profile.topics;

  const needsEviction = () =>
    Object.keys(topics).length > MAX_TOPICS ||
    Buffer.byteLength(serializeWithinCap(profile), "utf8") > MAX_BYTES;

  while (needsEviction()) {
    const candidates = Object.entries(topics).filter(
      ([slug]) => !protectedSlugs.has(slug)
    );
    if (candidates.length === 0) {
      break;
    }
    candidates.sort(([slugA, a], [slugB, b]) => {
      const aL3 = a.level === 3 ? 0 : 1;
      const bL3 = b.level === 3 ? 0 : 1;
      if (aL3 !== bL3) return aL3 - bL3;
      const msA = Date.parse(a.lastVerifiedISO) || 0;
      const msB = Date.parse(b.lastVerifiedISO) || 0;
      if (msA !== msB) return msA - msB;
      return slugA.localeCompare(slugB);
    });
    const [victimSlug] = candidates[0];
    delete topics[victimSlug];
    evicted.push(victimSlug);
  }

  return evicted;
}

const BOOLEAN_TRUE_VALUES = new Set(["true", "1", "yes"]);
const BOOLEAN_FALSE_VALUES = new Set(["false", "0", "no", "off", ""]);

function parseBooleanFlagValue(rawVal) {
  const normalized = String(rawVal).trim().toLowerCase();
  if (BOOLEAN_TRUE_VALUES.has(normalized)) {
    return { ok: true, value: true };
  }
  if (BOOLEAN_FALSE_VALUES.has(normalized)) {
    return { ok: true, value: false };
  }
  return { ok: false };
}

function parseCliArgs(argv) {
  const args = [...argv];
  const command = args.shift();
  const flags = {};
  const positionals = [];

  const BOOLEAN_FLAGS = new Set([
    "confirm",
    "no-profile",
    "evict-oldest",
    "all",
    "help",
    "version",
  ]);

  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (token === "-h") {
      flags.help = true;
      continue;
    }
    if (!token.startsWith("--")) {
      positionals.push(token);
      continue;
    }

    const eqIdx = token.indexOf("=");
    if (eqIdx !== -1) {
      const key = token.slice(2, eqIdx);
      const val = token.slice(eqIdx + 1);
      if (key === "json") {
        const trimmedVal = val.trim();
        if (trimmedVal.startsWith("{") || trimmedVal.startsWith("[")) {
          flags.jsonPayload = val;
          flags.json = true;
        } else {
          const parsedBool = parseBooleanFlagValue(val);
          if (!parsedBool.ok) {
            return {
              error: `Invalid boolean value "${val}" for --json. Expected true, 1, yes, false, 0, no, or off.`,
              exitCode: EXIT_CONSENT,
            };
          }
          flags.json = parsedBool.value;
        }
        continue;
      }
      if (BOOLEAN_FLAGS.has(key)) {
        const parsedBool = parseBooleanFlagValue(val);
        if (!parsedBool.ok) {
          return {
            error: `Invalid boolean value "${val}" for --${key}. Expected true, 1, yes, false, 0, no, or off.`,
            exitCode: EXIT_CONSENT,
          };
        }
        flags[key] = parsedBool.value;
        continue;
      }
      flags[key] = val;
      continue;
    }

    const key = token.slice(2);
    if (key === "json") {
      const next = args[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        flags.jsonPayload = next;
        flags.json = true;
        i += 1;
      } else {
        flags.json = true;
      }
      continue;
    }

    if (BOOLEAN_FLAGS.has(key)) {
      flags[key] = true;
      continue;
    }

    const next = args[i + 1];
    if (next === undefined || next.startsWith("--")) {
      return {
        error: `Missing value for flag --${key}`,
      };
    }
    flags[key] = next;
    i += 1;
  }

  return { command, flags, positionals };
}

function emitJson(obj, stream = process.stdout) {
  stream.write(`${JSON.stringify(obj, null, 2)}\n`);
}

function emitError(code, message, details = {}, exitCode = EXIT_ERROR) {
  emitJson(
    {
      ok: false,
      code,
      message,
      ...details,
    },
    process.stderr
  );
  return exitCode;
}

function primaryViolationCode(violations) {
  const priority = [
    "SECRET_FIREWALL",
    "REPO_DATA_IN_GLOBAL",
    "SCHEMA_UNKNOWN_FIELD",
    "TOPIC_CAP_EXCEEDED",
    "SIZE_CAP_EXCEEDED",
    "SCHEMA_INVALID_VALUE",
  ];
  for (const code of priority) {
    if (violations.some((v) => v.code === code)) {
      return code;
    }
  }
  return violations[0]?.code || "VALIDATION_ERROR";
}

function formatHumanInspect(report) {
  const lines = ["Teach Me Anything - Local Profile Inspection", ""];
  if (report.global) {
    lines.push("Global Preferences (Layer A):");
    lines.push(`  Path:   ${report.global.path}`);
    lines.push(`  Exists: ${report.global.exists}`);
    lines.push(`  Size:   ${report.global.bytes} / ${report.global.maxBytes} bytes`);
    if (report.global.exists && report.global.content) {
      lines.push(`  Mode:   ${report.global.content.modality} (pace: ${report.global.content.pace})`);
      lines.push(
        `  Anchors: ${
          report.global.content.anchors.length > 0
            ? report.global.content.anchors.join(", ")
            : "(none)"
        }`
      );
    }
    lines.push("");
  }
  if (report.repo) {
    lines.push("Repo Mastery Profile (Layer B):");
    lines.push(`  Path:      ${report.repo.path}`);
    lines.push(`  Exists:    ${report.repo.exists}`);
    lines.push(`  Gitignore: ${String(report.repo.ignored)}`);
    lines.push(`  Size:      ${report.repo.bytes} / ${report.repo.maxBytes} bytes`);
    lines.push(`  Topics:    ${report.repo.topicCount} / ${report.repo.maxTopics}`);
    if (report.repo.exists && report.repo.content) {
      const slugs = Object.keys(report.repo.content.topics || {}).sort();
      for (const slug of slugs) {
        const t = report.repo.content.topics[slug];
        lines.push(
          `    - ${slug}: L${t.level} (verified ${t.lastVerifiedISO}, next ${t.nextReviewISO})`
        );
      }
    }
    lines.push("");
  }
  return `${lines.join("\n")}\n`;
}

function handleInitGitignore(flags) {
  if (!flags.confirm) {
    return emitError(
      "CONSENT_REQUIRED",
      "Explicit consent (--confirm) is required before modifying .gitignore.",
      {},
      EXIT_CONSENT
    );
  }
  if (!flags.repo) {
    return emitError("MISSING_FLAG", "init-gitignore requires --repo <dir>.");
  }
  const result = ensureGitignore(flags.repo);
  if (!result.ok) {
    return emitError(result.code, result.message);
  }
  emitJson(result);
  return EXIT_OK;
}

function handleRead(flags) {
  if (flags["no-profile"]) {
    emitJson({ ephemeral: true, global: null, repo: null });
    return EXIT_OK;
  }

  const scope = flags.scope || "merged";
  if (!["global", "repo", "merged"].includes(scope)) {
    return emitError(
      "INVALID_FLAG",
      `--scope must be global, repo, or merged (received "${scope}").`
    );
  }

  const globalPath = resolveGlobalPath(flags.global);
  const repoPath = flags.repo ? resolveRepoProfilePath(flags.repo) : null;

  const out = {
    ephemeral: false,
    global: null,
    repo: null,
    meta: {},
  };

  if (scope === "global" || scope === "merged") {
    try {
      const loaded = readJsonFileIfExists(globalPath);
      out.meta.globalPath = globalPath;
      out.meta.globalExists = loaded.exists;
      if (loaded.exists) {
        const violations = validateGlobalPayload(loaded.data, {
          rawBytes: loaded.bytes,
          repoDir: flags.repo,
        });
        if (violations.length > 0) {
          return emitError(
            primaryViolationCode(violations),
            "Existing global preferences file failed validation.",
            { violations }
          );
        }
        out.global = loaded.data;
      } else {
        out.global = defaultGlobalPrefs();
      }
    } catch (err) {
      return emitError("IO_ERROR", `Failed reading global profile: ${err.message}`);
    }
  }

  if ((scope === "repo" || scope === "merged") && repoPath) {
    try {
      const loaded = readJsonFileIfExists(repoPath);
      out.meta.repoPath = repoPath;
      out.meta.repoExists = loaded.exists;
      if (loaded.exists) {
        const violations = validateRepoPayload(loaded.data, {
          rawBytes: loaded.bytes,
        });
        if (violations.length > 0) {
          return emitError(
            primaryViolationCode(violations),
            "Existing repo profile file failed validation.",
            { violations }
          );
        }
        out.repo = loaded.data;
      } else {
        out.repo = defaultRepoProfile();
      }
    } catch (err) {
      return emitError("IO_ERROR", `Failed reading repo profile: ${err.message}`);
    }
  } else if (scope === "repo" && !repoPath) {
    return emitError("MISSING_FLAG", "read --scope repo requires --repo <dir>.");
  }

  emitJson(out);
  return EXIT_OK;
}

function handleWriteGlobal(flags) {
  if (!flags.confirm) {
    return emitError(
      "CONSENT_REQUIRED",
      "Explicit consent (--confirm) is required before writing global preferences.",
      {},
      EXIT_CONSENT
    );
  }

  const globalPath = resolveGlobalPath(flags.global);
  const nowIso = new Date().toISOString();
  let candidate;

  if (flags.jsonPayload !== undefined) {
    let parsed;
    try {
      parsed = JSON.parse(flags.jsonPayload);
    } catch (err) {
      return emitError("INVALID_JSON", `Invalid --json payload: ${err.message}`);
    }
    if (!isPlainObject(parsed)) {
      return emitError(
        "SCHEMA_INVALID_VALUE",
        "Global preferences JSON payload must be an object."
      );
    }
    candidate = {
      schemaVersion: GLOBAL_SCHEMA_VERSION,
      updatedAtISO: nowIso,
      modality: "visual",
      pace: "standard",
      anchors: [],
      ...parsed,
    };
  } else {
    let base = defaultGlobalPrefs();
    if (fs.existsSync(globalPath)) {
      try {
        const existing = readJsonFileIfExists(globalPath);
        if (isPlainObject(existing.data)) {
          base = { ...base, ...existing.data };
        }
      } catch (err) {
        return emitError(
          "IO_ERROR",
          `Unable to read existing global profile: ${err.message}`
        );
      }
    }

    if (!flags.modality && !flags.pace && flags.anchors === undefined) {
      return emitError(
        "MISSING_FLAG",
        "write-global requires --json '<...>' or at least --modality / --pace / --anchors."
      );
    }

    const anchors =
      flags.anchors !== undefined
        ? flags.anchors === ""
          ? []
          : flags.anchors
              .split(",")
              .map((s) => s.trim())
              .filter((s) => s.length > 0)
        : base.anchors;

    candidate = {
      schemaVersion: GLOBAL_SCHEMA_VERSION,
      updatedAtISO: nowIso,
      modality: flags.modality || base.modality,
      pace: flags.pace || base.pace,
      anchors,
    };
  }

  const violations = validateGlobalPayload(candidate, {
    repoDir: flags.repo,
  });
  if (violations.length > 0) {
    return emitError(
      primaryViolationCode(violations),
      violations[0].message,
      { violations }
    );
  }

  const serialized = serializeWithinCap(candidate);
  const bytes = Buffer.byteLength(serialized, "utf8");
  if (bytes > MAX_BYTES) {
    return emitError(
      "SIZE_CAP_EXCEEDED",
      `Serialized global profile (${bytes} bytes) exceeds ${MAX_BYTES} bytes.`
    );
  }

  try {
    atomicWriteFile0600(globalPath, serialized);
  } catch (err) {
    return emitError("IO_ERROR", `Failed writing global profile: ${err.message}`);
  }

  emitJson({
    ok: true,
    path: globalPath,
    bytes,
    maxBytes: MAX_BYTES,
    profile: candidate,
  });
  return EXIT_OK;
}

function buildTopicEntry(rawEntry, defaultIso) {
  const lastVerifiedISO =
    rawEntry.lastVerifiedISO || rawEntry.verifiedAt || defaultIso;
  const level = rawEntry.level;

  const entry = {
    level,
    lastVerifiedISO,
    nextReviewISO: rawEntry.nextReviewISO,
  };

  if (
    entry.nextReviewISO === undefined &&
    Number.isInteger(level) &&
    level >= 0 &&
    level <= 3 &&
    isValidUtcIso(lastVerifiedISO)
  ) {
    entry.nextReviewISO = computeNextReviewISO(lastVerifiedISO, level);
  }

  if (rawEntry.gapHint !== undefined && rawEntry.gapHint !== "") {
    entry.gapHint = rawEntry.gapHint;
  }

  // Preserve any unknown fields so validateRepoPayload rejects them explicitly.
  for (const [k, v] of Object.entries(rawEntry)) {
    if (
      k !== "topic" &&
      k !== "verifiedAt" &&
      !ALLOWED_TOPIC_KEYS.has(k)
    ) {
      entry[k] = v;
    }
  }

  return entry;
}

function handleWriteRepo(flags) {
  if (!flags.confirm) {
    return emitError(
      "CONSENT_REQUIRED",
      "Explicit consent (--confirm) is required before writing repo profile.",
      {},
      EXIT_CONSENT
    );
  }

  if (!flags.repo) {
    return emitError("MISSING_FLAG", "write-repo requires --repo <dir>.");
  }

  const nowIso = new Date().toISOString();
  const repoProfilePath = resolveRepoProfilePath(flags.repo);

  let existingProfile = {
    schemaVersion: REPO_SCHEMA_VERSION,
    updatedAtISO: nowIso,
    topics: {},
  };

  if (fs.existsSync(repoProfilePath)) {
    try {
      const loaded = readJsonFileIfExists(repoProfilePath);
      if (!isPlainObject(loaded.data) || !isPlainObject(loaded.data.topics)) {
        return emitError(
          "INVALID_JSON",
          "Existing repo profile is malformed; inspect or wipe before writing."
        );
      }
      existingProfile = {
        schemaVersion: REPO_SCHEMA_VERSION,
        updatedAtISO: nowIso,
        topics: { ...loaded.data.topics },
      };
    } catch (err) {
      return emitError(
        "IO_ERROR",
        `Failed reading existing repo profile: ${err.message}`
      );
    }
  }

  let nextProfile;
  const protectedSlugs = new Set();

  if (flags.jsonPayload !== undefined) {
    let parsed;
    try {
      parsed = JSON.parse(flags.jsonPayload);
    } catch (err) {
      return emitError("INVALID_JSON", `Invalid --json payload: ${err.message}`);
    }
    if (!isPlainObject(parsed)) {
      return emitError(
        "SCHEMA_INVALID_VALUE",
        "Repo profile JSON payload must be an object."
      );
    }

    if ("topics" in parsed || "schemaVersion" in parsed) {
      // Full repo profile payload
      const nextTopics = {};
      if (isPlainObject(parsed.topics)) {
        for (const [slug, rawTopic] of Object.entries(parsed.topics)) {
          if (isPlainObject(rawTopic)) {
            nextTopics[slug] = buildTopicEntry(rawTopic, nowIso);
          } else {
            nextTopics[slug] = rawTopic;
          }
        }
      }
      nextProfile = {
        ...parsed,
        schemaVersion:
          parsed.schemaVersion !== undefined
            ? parsed.schemaVersion
            : REPO_SCHEMA_VERSION,
        updatedAtISO:
          parsed.updatedAtISO !== undefined ? parsed.updatedAtISO : nowIso,
        topics: isPlainObject(parsed.topics) ? nextTopics : parsed.topics,
      };
    } else if ("topic" in parsed) {
      // Single-topic upsert payload
      const slug = parsed.topic;
      if (typeof slug !== "string" || slug.length === 0) {
        return emitError(
          "SCHEMA_INVALID_VALUE",
          'Single-topic JSON payload requires a non-empty string "topic".'
        );
      }
      const entry = buildTopicEntry(parsed, nowIso);
      nextProfile = {
        schemaVersion: REPO_SCHEMA_VERSION,
        updatedAtISO:
          parsed.lastVerifiedISO || parsed.verifiedAt || nowIso,
        topics: {
          ...existingProfile.topics,
          [slug]: entry,
        },
      };
      protectedSlugs.add(slug);
    } else {
      // Preserve unknown keys so strict schema validator emits SCHEMA_UNKNOWN_FIELD
      nextProfile = {
        schemaVersion: REPO_SCHEMA_VERSION,
        updatedAtISO: nowIso,
        topics: existingProfile.topics,
        ...parsed,
      };
    }
  } else {
    if (!flags.topic || flags.level === undefined) {
      return emitError(
        "MISSING_FLAG",
        "write-repo requires --json '<...>' or --topic <slug> --level <0|1|2|3>."
      );
    }
    const levelNum = Number(flags.level);
    const verifiedAt = flags["verified-at"] || nowIso;
    const entry = buildTopicEntry(
      {
        level: Number.isInteger(levelNum) ? levelNum : flags.level,
        lastVerifiedISO: verifiedAt,
        gapHint: flags["gap-hint"],
      },
      verifiedAt
    );
    nextProfile = {
      schemaVersion: REPO_SCHEMA_VERSION,
      updatedAtISO: verifiedAt,
      topics: {
        ...existingProfile.topics,
        [flags.topic]: entry,
      },
    };
    protectedSlugs.add(flags.topic);
  }

  // Pre-validate non-cap rules first so secrets / bad schema fail before any eviction or gitignore touch.
  const preViolations = validateRepoPayload(nextProfile);
  const nonCapViolations = preViolations.filter(
    (v) => v.code !== "TOPIC_CAP_EXCEEDED" && v.code !== "SIZE_CAP_EXCEEDED"
  );
  if (nonCapViolations.length > 0) {
    return emitError(
      primaryViolationCode(nonCapViolations),
      nonCapViolations[0].message,
      { violations: nonCapViolations }
    );
  }

  let evicted = [];
  if (flags["evict-oldest"] && isPlainObject(nextProfile.topics)) {
    evicted = evictTopicsToFit(nextProfile, protectedSlugs);
  }

  const finalViolations = validateRepoPayload(nextProfile);
  if (finalViolations.length > 0) {
    return emitError(
      primaryViolationCode(finalViolations),
      finalViolations[0].message,
      { violations: finalViolations }
    );
  }

  // Enforce auto-gitignore guard BEFORE writing any profile bytes.
  const gi = ensureGitignore(flags.repo);
  if (!gi.ok) {
    return emitError(gi.code, gi.message);
  }

  const serialized = serializeWithinCap(nextProfile);
  const bytes = Buffer.byteLength(serialized, "utf8");
  if (bytes > MAX_BYTES) {
    return emitError(
      "SIZE_CAP_EXCEEDED",
      `Serialized repo profile (${bytes} bytes) exceeds ${MAX_BYTES} bytes.`
    );
  }

  try {
    atomicWriteFile0600(repoProfilePath, serialized);
  } catch (err) {
    return emitError("IO_ERROR", `Failed writing repo profile: ${err.message}`);
  }

  emitJson({
    ok: true,
    path: repoProfilePath,
    bytes,
    maxBytes: MAX_BYTES,
    topicCount: Object.keys(nextProfile.topics).length,
    maxTopics: MAX_TOPICS,
    evicted,
    gitignore: {
      added: gi.added,
      ignored: gi.ignored,
    },
    profile: nextProfile,
  });
  return EXIT_OK;
}

function handleDue(flags) {
  if (!flags.repo) {
    return emitError("MISSING_FLAG", "due requires --repo <dir>.");
  }

  const asOfISO = flags.now || flags["as-of"] || new Date().toISOString();
  if (!isValidUtcIso(asOfISO)) {
    return emitError(
      "SCHEMA_INVALID_VALUE",
      `Invalid timestamp for --now/--as-of: "${asOfISO}". Must be UTC ISO-8601.`
    );
  }

  const repoProfilePath = resolveRepoProfilePath(flags.repo);
  let loaded;
  try {
    loaded = readJsonFileIfExists(repoProfilePath);
  } catch (err) {
    return emitError("IO_ERROR", `Failed reading repo profile: ${err.message}`);
  }

  if (!loaded.exists) {
    emitJson({
      asOfISO,
      totalTopics: 0,
      dueCount: 0,
      due: [],
    });
    return EXIT_OK;
  }

  const violations = validateRepoPayload(loaded.data, {
    rawBytes: loaded.bytes,
  });
  if (violations.length > 0) {
    return emitError(
      primaryViolationCode(violations),
      "Existing repo profile failed validation.",
      { violations }
    );
  }

  const asOfMs = Date.parse(asOfISO);
  const entries = Object.entries(loaded.data.topics);
  const due = [];

  for (const [topic, entry] of entries) {
    const nextMs = Date.parse(entry.nextReviewISO);
    if (nextMs <= asOfMs) {
      const overdueDays = Math.max(
        0,
        Math.floor((asOfMs - nextMs) / (24 * 60 * 60 * 1000))
      );
      const item = {
        topic,
        level: entry.level,
        lastVerifiedISO: entry.lastVerifiedISO,
        nextReviewISO: entry.nextReviewISO,
        overdueDays,
      };
      if (entry.gapHint !== undefined) {
        item.gapHint = entry.gapHint;
      }
      due.push(item);
    }
  }

  due.sort((a, b) => {
    const diff = Date.parse(a.nextReviewISO) - Date.parse(b.nextReviewISO);
    if (diff !== 0) return diff;
    return a.topic.localeCompare(b.topic);
  });

  emitJson({
    asOfISO,
    totalTopics: entries.length,
    dueCount: due.length,
    due,
  });
  return EXIT_OK;
}

function handleInspect(flags) {
  const scope = flags.scope || "all";
  if (!["global", "repo", "all"].includes(scope)) {
    return emitError(
      "INVALID_FLAG",
      `--scope must be global, repo, or all (received "${scope}").`
    );
  }

  const report = {};

  if (scope === "global" || scope === "all") {
    const globalPath = resolveGlobalPath(flags.global);
    try {
      const loaded = readJsonFileIfExists(globalPath);
      const violations = loaded.exists
        ? validateGlobalPayload(loaded.data, {
            rawBytes: loaded.bytes,
            repoDir: flags.repo,
          })
        : [];
      report.global = {
        path: globalPath,
        exists: loaded.exists,
        bytes: loaded.bytes,
        maxBytes: MAX_BYTES,
        valid: violations.length === 0,
        violations,
        content:
          loaded.exists && violations.length === 0 ? loaded.data : null,
      };
    } catch (err) {
      report.global = {
        path: globalPath,
        exists: fs.existsSync(globalPath),
        bytes: 0,
        maxBytes: MAX_BYTES,
        valid: false,
        violations: [{ code: "IO_ERROR", message: err.message }],
        content: null,
      };
    }
  }

  if ((scope === "repo" || scope === "all") && flags.repo) {
    const repoRoot = path.resolve(flags.repo);
    const repoPath = resolveRepoProfilePath(repoRoot);
    const isGit =
      fs.existsSync(repoRoot) && fs.statSync(repoRoot).isDirectory()
        ? checkGitWorktree(repoRoot)
        : false;
    const ignored = isGit ? checkGitIgnored(repoRoot) : "not-git";

    try {
      const loaded = readJsonFileIfExists(repoPath);
      const violations = loaded.exists
        ? validateRepoPayload(loaded.data, { rawBytes: loaded.bytes })
        : [];
      const topicCount =
        loaded.exists && isPlainObject(loaded.data?.topics)
          ? Object.keys(loaded.data.topics).length
          : 0;
      report.repo = {
        path: repoPath,
        exists: loaded.exists,
        ignored,
        bytes: loaded.bytes,
        maxBytes: MAX_BYTES,
        topicCount,
        maxTopics: MAX_TOPICS,
        valid: violations.length === 0,
        violations,
        content:
          loaded.exists && violations.length === 0 ? loaded.data : null,
      };
    } catch (err) {
      report.repo = {
        path: repoPath,
        exists: fs.existsSync(repoPath),
        ignored,
        bytes: 0,
        maxBytes: MAX_BYTES,
        topicCount: 0,
        maxTopics: MAX_TOPICS,
        valid: false,
        violations: [{ code: "IO_ERROR", message: err.message }],
        content: null,
      };
    }
  } else if (scope === "repo" && !flags.repo) {
    return emitError("MISSING_FLAG", "inspect --scope repo requires --repo <dir>.");
  }

  if (flags.json) {
    emitJson(report);
  } else {
    process.stdout.write(formatHumanInspect(report));
  }
  return EXIT_OK;
}

function handleWipe(flags) {
  if (!flags.confirm) {
    return emitError(
      "CONSENT_REQUIRED",
      "Explicit consent (--confirm) is required before wiping profile files.",
      {},
      EXIT_CONSENT
    );
  }

  let scope = flags.scope;
  if (!scope) {
    if (flags.repo && flags.global) {
      scope = "all";
    } else if (flags.repo) {
      scope = "repo";
    } else {
      scope = "global";
    }
  }

  if (!["global", "repo", "all"].includes(scope)) {
    return emitError(
      "INVALID_FLAG",
      `--scope must be global, repo, or all (received "${scope}").`
    );
  }

  if ((scope === "repo" || scope === "all") && !flags.repo) {
    return emitError(
      "MISSING_FLAG",
      `wipe --scope ${scope} requires --repo <dir>.`
    );
  }

  const targets = [];
  if (scope === "global" || scope === "all") {
    targets.push({ scope: "global", path: resolveGlobalPath(flags.global) });
  }
  if (scope === "repo" || scope === "all") {
    targets.push({ scope: "repo", path: resolveRepoProfilePath(flags.repo) });
  }

  const wiped = [];
  for (const target of targets) {
    const existedBefore = fs.existsSync(target.path);
    try {
      fs.rmSync(target.path, { force: true });
    } catch (err) {
      return emitError(
        "IO_ERROR",
        `Failed deleting ${target.path}: ${err.message}`
      );
    }
    wiped.push({
      scope: target.scope,
      path: target.path,
      existedBefore,
      existsAfter: fs.existsSync(target.path),
    });
  }

  emitJson({
    ok: true,
    scope,
    wiped,
  });
  return EXIT_OK;
}

function handleValidate(flags) {
  const kind = flags.kind || flags.scope;
  if (!flags.file) {
    return emitError("MISSING_FLAG", "validate requires --file <path>.");
  }
  if (!kind || !["global", "repo"].includes(kind)) {
    return emitError(
      "MISSING_FLAG",
      "validate requires --kind <global|repo> (or --scope <global|repo>)."
    );
  }

  const filePath = path.resolve(flags.file);
  let loaded;
  try {
    loaded = readJsonFileIfExists(filePath);
  } catch (err) {
    return emitError("INVALID_JSON", `Failed to parse ${filePath}: ${err.message}`);
  }

  if (!loaded.exists) {
    return emitError("IO_ERROR", `File does not exist: ${filePath}`);
  }

  const violations =
    kind === "global"
      ? validateGlobalPayload(loaded.data, {
          rawBytes: loaded.bytes,
          repoDir: flags.repo,
        })
      : validateRepoPayload(loaded.data, { rawBytes: loaded.bytes });

  if (violations.length > 0) {
    return emitError(
      primaryViolationCode(violations),
      violations[0].message,
      {
        kind,
        file: filePath,
        bytes: loaded.bytes,
        violations,
      }
    );
  }

  emitJson({
    ok: true,
    kind,
    file: filePath,
    bytes: loaded.bytes,
    maxBytes: MAX_BYTES,
    violations: [],
  });
  return EXIT_OK;
}

function printHelp() {
  const help = [
    "Usage: node profile_ops.mjs <command> [flags]",
    "",
    "Commands:",
    "  init-gitignore  --repo <dir> --confirm",
    "  read            [--global <path>] [--repo <dir>] [--scope global|repo|merged] [--no-profile] [--json]",
    "  write-global    [--global <path>] (--json '<...>' | --modality <enum> [--pace <enum>] [--anchors <csv>]) --confirm",
    "  write-repo      --repo <dir> (--json '<...>' | --topic <slug> --level <0..3> [--gap-hint <str>] [--verified-at <iso>]) [--evict-oldest] --confirm",
    "  due             --repo <dir> [--now <iso> | --as-of <iso>] [--json]",
    "  inspect         [--global <path>] [--repo <dir>] [--scope global|repo|all] [--json]",
    "  wipe            [--global <path>] [--repo <dir>] [--scope global|repo|all] --confirm [--json]",
    "  validate        --file <path> (--kind <global|repo> | --scope <global|repo>)",
    "",
    "Exit codes:",
    "  0  Success",
    "  1  Validation, Secret Firewall, gitignore, cap, schema, or IO error",
    "  2  Missing --confirm consent gate (CONSENT_REQUIRED)",
  ].join("\n");
  process.stdout.write(`${help}\n`);
}

export function runCli(argv) {
  const parsed = parseCliArgs(argv);
  if (parsed.error) {
    return emitError(
      "INVALID_FLAG",
      parsed.error,
      {},
      parsed.exitCode ?? EXIT_ERROR
    );
  }

  const { command, flags } = parsed;
  if (!command || flags.help || command === "help" || command === "--help") {
    printHelp();
    return EXIT_OK;
  }

  switch (command) {
    case "init-gitignore":
      return handleInitGitignore(flags);
    case "read":
      return handleRead(flags);
    case "write-global":
      return handleWriteGlobal(flags);
    case "write-repo":
      return handleWriteRepo(flags);
    case "due":
      return handleDue(flags);
    case "inspect":
      return handleInspect(flags);
    case "wipe":
      return handleWipe(flags);
    case "validate":
      return handleValidate(flags);
    default:
      return emitError("UNKNOWN_COMMAND", `Unknown command: "${command}".`);
  }
}

const isDirectRun =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectRun) {
  const exitCode = runCli(process.argv.slice(2));
  process.exit(exitCode);
}

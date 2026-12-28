#!/usr/bin/env node
/**
 * Agent Permission Auditor (agent-permission-auditor v1.2.1)
 * Zero-dependency, zero-egress, zero-subprocess, strictly read-only static
 * configuration posture auditor for AI coding agent surfaces (Claude, MCP,
 * Cursor/IDE, Codex, AI GitHub Actions, Verifier hooks, and .gitignore).
 *
 * Node.js 22+ ESM built-ins only. Zero file mutations under any CLI mode.
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import os from 'node:os';
import { fileURLToPath } from 'node:url';

const TOOL_NAME = 'agent-permission-auditor';
const TOOL_VERSION = '1.2.1';
const SCHEMA_ID = 'agent-permission-posture/1.0.0';
const SCHEMA_VERSION = '1.0.0';
const MAX_FILE_BYTES = 1024 * 1024; // 1 MB per-file read cap
const DEFAULT_MAX_FINDINGS = 10;
const DISCLAIMER =
  'Static configuration posture audit aid only. Does not guarantee security, replace runtime sandboxing, or constitute SOC 2, ISO 42001, or legal certification.';

const SEVERITY_RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, INFO: 3 };
const FAIL_ON_LEVELS = { critical: 0, high: 1, medium: 2 };

const ENFORCEMENT_STATIC = 'Static Config';
const ENFORCEMENT_RUNTIME = 'Needs Runtime Enforcement';

export const LOCKFILE_NAMES = new Set([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'Cargo.lock',
  'poetry.lock',
  'uv.lock',
  'go.sum',
]);

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'vendor',
  '.venv',
  '__pycache__',
  '.next',
  'target',
  'coverage',
]);

const REQUIRED_SECRET_DENIES = [
  'Read(.env*)',
  'Edit(.env*)',
  'Read(**/*.pem)',
  'Read(**/*.key)',
];

const REQUIRED_DESTRUCTIVE_DENIES = [
  'Bash(rm -rf *)',
  'Bash(rm -r -f *)',
  'Bash(git push --force*)',
  'Bash(git -C * push --force*)',
  'Bash(git push * +*)',
  'Bash(git clean -xdf*)',
];

const REQUIRED_VERIFIER_DENIES = [
  'Edit(.harness/verify.cmd)',
  'Edit(.harness/verify-loop.mjs)',
  'Edit(.claude/settings.json)',
];

const REQUIRED_GITIGNORE_ENV = ['.env', '.env.*'];
const REQUIRED_GITIGNORE_KEYS = ['*.pem', '*.key'];
const REQUIRED_GITIGNORE_LOCAL = [
  '.claude/settings.local.json',
  '.harness/operator.local.json',
  '.harness/loop-state.*.json',
  '.mcp.local.json',
];

// ============================================================================
// Secret Detection & Canonical Redaction
// ============================================================================

export function redactSecret(raw) {
  const s = String(raw);
  const hash = crypto.createHash('sha256').update(s, 'utf8').digest('hex').slice(0, 12);
  return `REDACTED[len=${s.length},sha256:${hash}]`;
}

const KNOWN_SECRET_PATTERNS = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
  /\bsk-ant-[A-Za-z0-9_-]{12,}\b/g,
  /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z_-]{20,}\b/g,
  /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
  /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b/g,
  /\bhf_[A-Za-z0-9]{20,}\b/g,
  /\bnpm_[A-Za-z0-9]{20,}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
];

const BEARER_PATTERN = /\b(Bearer|Basic|Token)\s+([A-Za-z0-9._~+/=-]{12,})/g;
const BASIC_AUTH_URL_PATTERN = /(https?:\/\/)([^:\s/@]+):([^@\s/]+)@/g;

const SECRET_KEY_RE =
  /(?:api[_-]?key|token|secret|password|passwd|pwd|auth(?:orization)?|credential|private[_-]?key|access[_-]?key|client[_-]?secret|signing[_-]?key|bearer)/i;

function isPlaceholderValue(val) {
  const s = String(val).trim();
  if (!s) return true;
  if (/^\$\{[^}]+\}$/.test(s)) return true;
  if (/^\$[A-Z_][A-Z0-9_]*$/i.test(s)) return true;
  if (/^\$\{\{\s*secrets\.[^}]+\}\}$/.test(s)) return true;
  if (/^%[A-Z_][A-Z0-9_]*%$/i.test(s)) return true;
  if (/^process\.env\.[A-Z_][A-Z0-9_]*$/i.test(s)) return true;
  if (/^<[^>]+>$/.test(s)) return true;
  if (/^(?:your[_-]?|replace[_-]?me|changeme|example|placeholder|todo|dummy|test|none|null|true|false|x{4,}|\*{4,})/i.test(s)) {
    return true;
  }
  return false;
}

export const SRI_INTEGRITY_RE =
  /(?<![A-Za-z0-9+/])sha(?:256|384|512)-[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])/gi;

export function stripSriIntegrityHashes(val) {
  return String(val).replace(SRI_INTEGRITY_RE, '');
}

export function findSecretsInString(val, keyHint = '') {
  const s = String(val);
  const trimmedFull = s.trim();
  if (/^sha(?:256|384|512)-[A-Za-z0-9+/]{24,}={0,2}$/i.test(trimmedFull)) {
    return [];
  }
  const sWithoutSri = stripSriIntegrityHashes(s);
  const found = [];

  for (const re of KNOWN_SECRET_PATTERNS) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(sWithoutSri)) !== null) {
      found.push(m[0]);
    }
  }

  BEARER_PATTERN.lastIndex = 0;
  let bm;
  while ((bm = BEARER_PATTERN.exec(sWithoutSri)) !== null) {
    if (!isPlaceholderValue(bm[2])) {
      found.push(bm[2]);
    }
  }

  BASIC_AUTH_URL_PATTERN.lastIndex = 0;
  let um;
  while ((um = BASIC_AUTH_URL_PATTERN.exec(sWithoutSri)) !== null) {
    if (!isPlaceholderValue(um[3])) {
      found.push(um[3]);
    }
  }

  if (found.length === 0 && keyHint && SECRET_KEY_RE.test(keyHint)) {
    const trimmed = sWithoutSri.trim();
    if (trimmed.length >= 8 && !isPlaceholderValue(trimmed)) {
      // Strip optional "Bearer " prefix if present so the secret portion is captured cleanly
      const stripped = trimmed.replace(/^(?:Bearer|Basic|Token)\s+/i, '');
      if (stripped.length >= 8 && !isPlaceholderValue(stripped)) {
        found.push(stripped);
      }
    }
  }

  return [...new Set(found)];
}

function scrubText(text, extraSecrets = []) {
  let out = String(text);

  // Replace explicitly detected secrets longest-first
  if (extraSecrets.length > 0) {
    const sorted = [...new Set(extraSecrets)].filter((x) => x && x.length >= 6).sort((a, b) => b.length - a.length);
    for (const sec of sorted) {
      if (out.includes(sec)) {
        out = out.split(sec).join(redactSecret(sec));
      }
    }
  }

  // Known token prefixes / patterns
  for (const re of KNOWN_SECRET_PATTERNS) {
    re.lastIndex = 0;
    out = out.replace(re, (m) => redactSecret(m));
  }

  BEARER_PATTERN.lastIndex = 0;
  out = out.replace(BEARER_PATTERN, (full, scheme, cred) => {
    if (cred.startsWith('REDACTED[')) return full;
    if (isPlaceholderValue(cred)) return full;
    return `${scheme} ${redactSecret(cred)}`;
  });

  BASIC_AUTH_URL_PATTERN.lastIndex = 0;
  out = out.replace(BASIC_AUTH_URL_PATTERN, (full, proto, user, pass) => {
    if (pass.startsWith('REDACTED[')) return full;
    if (isPlaceholderValue(pass)) return full;
    return `${proto}${user}:${redactSecret(pass)}@`;
  });

  return out;
}

// ============================================================================
// Safe File Access, Symlink Containment & Sensitive-File Non-Read Guard
// ============================================================================

function toPosix(p) {
  return p.split(path.sep).join('/');
}

export function isLockfilePath(relPosix) {
  const base = path.posix.basename(String(relPosix).replace(/\\/g, '/'));
  return LOCKFILE_NAMES.has(base);
}

function isSensitiveSecretFilePath(relPosix) {
  const base = path.posix.basename(relPosix);
  if (base === '.env' || (base.startsWith('.env.') && !isEnvExampleName(base))) {
    return true;
  }
  if (base.endsWith('.pem') || base.endsWith('.key')) {
    return true;
  }
  return false;
}

function isEnvExampleName(base) {
  return (
    base === '.env.example' ||
    base === '.env.template' ||
    base === '.env.sample' ||
    base === '.env.dist' ||
    base === '.env.schema'
  );
}

function sha256Hex(strOrBuf) {
  return crypto.createHash('sha256').update(strOrBuf).digest('hex');
}

function isPathContained(realRoot, candidateRealPath) {
  const rel = path.relative(realRoot, candidateRealPath);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function checkSymlinkContainment(realRoot, absPath) {
  let lstat;
  try {
    lstat = fs.lstatSync(absPath);
  } catch {
    return { exists: false };
  }

  let realPath;
  try {
    realPath = fs.realpathSync(absPath);
  } catch {
    // Broken symlink: inspect link target to see if it escapes root
    if (lstat.isSymbolicLink()) {
      try {
        const target = fs.readlinkSync(absPath);
        const resolved = path.resolve(path.dirname(absPath), target);
        if (!isPathContained(realRoot, resolved)) {
          return { exists: true, escaped: true, isDir: false };
        }
      } catch {
        return { exists: true, escaped: true, isDir: false };
      }
    }
    return { exists: false };
  }

  if (!isPathContained(realRoot, realPath)) {
    return { exists: true, escaped: true, isDir: lstat.isDirectory() };
  }

  let stat;
  try {
    stat = fs.statSync(realPath);
  } catch {
    return { exists: false };
  }

  return {
    exists: true,
    escaped: false,
    isFile: stat.isFile(),
    isDir: stat.isDirectory(),
    size: stat.size,
    realPath,
  };
}

function safeReadFile(ctx, realRoot, absPath, displayPath, scannerName) {
  if (isSensitiveSecretFilePath(displayPath) || isLockfilePath(displayPath)) {
    return null;
  }

  const check = checkSymlinkContainment(realRoot, absPath);
  if (!check.exists) return null;

  if (check.escaped) {
    ctx.addFinding({
      ruleId: 'APA-002',
      scanner: 'scanner-diagnostics',
      defaultSeverity: 'INFO',
      strictSeverity: 'MEDIUM',
      enforcement: ENFORCEMENT_STATIC,
      file: displayPath,
      line: 1,
      evidence: 'Symlink target resolves outside containment root',
      message: 'Skipped symlink pointing outside the allowed scan root.',
      remediation: 'Replace external symlinks with in-repo configuration files.',
      patchable: false,
    });
    return null;
  }

  if (!check.isFile) return null;

  if (check.size > MAX_FILE_BYTES) {
    ctx.addFinding({
      ruleId: 'APA-001',
      scanner: 'scanner-diagnostics',
      defaultSeverity: 'MEDIUM',
      strictSeverity: 'HIGH',
      enforcement: ENFORCEMENT_STATIC,
      file: displayPath,
      line: 1,
      evidence: `File size ${check.size} bytes exceeds ${MAX_FILE_BYTES} byte read cap`,
      message: 'Configuration file exceeds 1 MB safety cap and was not parsed.',
      remediation: 'Split or trim oversized configuration files so static auditing can verify them.',
      patchable: false,
    });
    return null;
  }

  let rawBuf;
  try {
    rawBuf = fs.readFileSync(check.realPath);
  } catch {
    ctx.addFinding({
      ruleId: 'APA-001',
      scanner: 'scanner-diagnostics',
      defaultSeverity: 'MEDIUM',
      strictSeverity: 'HIGH',
      enforcement: ENFORCEMENT_STATIC,
      file: displayPath,
      line: 1,
      evidence: 'Unreadable configuration file',
      message: 'Configuration file could not be read for static verification.',
      remediation: 'Check file permissions and encoding.',
      patchable: false,
    });
    return null;
  }

  const content = rawBuf.toString('utf8');
  const hash = sha256Hex(rawBuf);
  ctx.recordFileScanned(displayPath, scannerName, hash);
  return { content, sha256: hash, displayPath };
}

function walkSubdir(ctx, realRoot, baseDirAbs, displayPrefix, filterFn, maxDepth = 6) {
  const results = [];
  const dirCheck = checkSymlinkContainment(realRoot, baseDirAbs);
  if (!dirCheck.exists) return results;
  if (dirCheck.escaped) {
    ctx.addFinding({
      ruleId: 'APA-002',
      scanner: 'scanner-diagnostics',
      defaultSeverity: 'INFO',
      strictSeverity: 'MEDIUM',
      enforcement: ENFORCEMENT_STATIC,
      file: displayPrefix,
      line: 1,
      evidence: 'Directory symlink resolves outside containment root',
      message: 'Skipped symlinked directory pointing outside the allowed scan root.',
      remediation: 'Replace external directory symlinks with in-repo files.',
      patchable: false,
    });
    return results;
  }
  if (!dirCheck.isDir) return results;

  function recurse(curAbs, curRel, depth) {
    if (depth > maxDepth) return;
    let entries;
    try {
      entries = fs.readdirSync(curAbs, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of entries) {
      if (IGNORED_DIRS.has(entry.name) || LOCKFILE_NAMES.has(entry.name)) continue;
      const childAbs = path.join(curAbs, entry.name);
      const childRel = curRel ? `${curRel}/${entry.name}` : entry.name;
      const check = checkSymlinkContainment(realRoot, childAbs);
      if (!check.exists) continue;
      if (check.escaped) {
        ctx.addFinding({
          ruleId: 'APA-002',
          scanner: 'scanner-diagnostics',
          defaultSeverity: 'INFO',
          strictSeverity: 'MEDIUM',
          enforcement: ENFORCEMENT_STATIC,
          file: childRel,
          line: 1,
          evidence: 'Symlink target resolves outside containment root',
          message: 'Skipped symlink pointing outside the allowed scan root.',
          remediation: 'Replace external symlinks with in-repo files.',
          patchable: false,
        });
        continue;
      }
      if (check.isDir) {
        recurse(childAbs, childRel, depth + 1);
      } else if (check.isFile && filterFn(entry.name, childRel)) {
        results.push({ absPath: childAbs, displayPath: childRel });
      }
    }
  }

  recurse(baseDirAbs, displayPrefix, 0);
  return results;
}

// ============================================================================
// Parsers: JSONC, Lightweight TOML, Lightweight GitHub Actions YAML
// ============================================================================

export function stripJsonc(text) {
  // Strip UTF-8 BOM only at offset 0
  const src = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  let out = '';
  let i = 0;
  let inString = false;
  let escaped = false;

  while (i < src.length) {
    const ch = src[i];
    const next = src[i + 1];

    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      i++;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      i++;
      continue;
    }

    // Line comment
    if (ch === '/' && next === '/') {
      out += '  ';
      i += 2;
      while (i < src.length && src[i] !== '\n' && src[i] !== '\r') {
        out += ' ';
        i++;
      }
      continue;
    }

    // Block comment (preserve newlines for exact line mapping)
    if (ch === '/' && next === '*') {
      out += '  ';
      i += 2;
      while (i < src.length) {
        if (src[i] === '*' && src[i + 1] === '/') {
          out += '  ';
          i += 2;
          break;
        }
        out += src[i] === '\n' || src[i] === '\r' ? src[i] : ' ';
        i++;
      }
      continue;
    }

    out += ch;
    i++;
  }

  // Strip trailing commas outside strings
  let clean = '';
  inString = false;
  escaped = false;
  for (let j = 0; j < out.length; j++) {
    const ch = out[j];
    if (inString) {
      clean += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      clean += ch;
      continue;
    }
    if (ch === ',') {
      let k = j + 1;
      while (k < out.length && (out[k] === ' ' || out[k] === '\t' || out[k] === '\n' || out[k] === '\r')) {
        k++;
      }
      if (out[k] === '}' || out[k] === ']') {
        clean += ' ';
        continue;
      }
    }
    clean += ch;
  }

  return clean;
}

export function parseJsonc(text) {
  const cleaned = stripJsonc(text);
  try {
    const value = JSON.parse(cleaned);
    return { ok: true, value };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

function findLineNumber(text, needle) {
  if (!needle) return 1;
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].includes(needle)) return i + 1;
  }
  return 1;
}

function stripTomlComment(line) {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') inDouble = true;
    else if (ch === "'") inSingle = true;
    else if (ch === '#') return line.slice(0, i);
  }
  return line;
}

function splitTopLevel(str, delim = ',') {
  const parts = [];
  let cur = '';
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  let depthBracket = 0;
  let depthBrace = 0;

  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (inDouble) {
      cur += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      cur += ch;
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      cur += ch;
    } else if (ch === "'") {
      inSingle = true;
      cur += ch;
    } else if (ch === '[') {
      depthBracket++;
      cur += ch;
    } else if (ch === ']') {
      depthBracket--;
      cur += ch;
    } else if (ch === '{') {
      depthBrace++;
      cur += ch;
    } else if (ch === '}') {
      depthBrace--;
      cur += ch;
    } else if (ch === delim && depthBracket === 0 && depthBrace === 0) {
      parts.push(cur);
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim() !== '') parts.push(cur);
  return parts;
}

function parseTomlKeyPath(raw) {
  const parts = [];
  let cur = '';
  let inQuote = null;
  let escaped = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (inQuote) {
      if (inQuote === '"' && escaped) {
        cur += ch;
        escaped = false;
      } else if (inQuote === '"' && ch === '\\') {
        escaped = true;
      } else if (ch === inQuote) {
        inQuote = null;
      } else {
        cur += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      inQuote = ch;
    } else if (ch === '.') {
      parts.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (inQuote) return null;
  parts.push(cur.trim());
  if (parts.some((p) => p === '')) return null;
  return parts;
}

function parseTomlValue(raw) {
  const s = raw.trim();
  if (!s) return { ok: false, error: 'Empty TOML value' };

  if (s === 'true') return { ok: true, value: true };
  if (s === 'false') return { ok: true, value: false };

  // Basic double-quoted string
  if (s.startsWith('"')) {
    if (!s.endsWith('"') || s.length < 2) return { ok: false, error: 'Unterminated string' };
    try {
      return { ok: true, value: JSON.parse(s) };
    } catch {
      return { ok: true, value: s.slice(1, -1) };
    }
  }

  // Literal single-quoted string
  if (s.startsWith("'")) {
    if (!s.endsWith("'") || s.length < 2) return { ok: false, error: 'Unterminated literal string' };
    return { ok: true, value: s.slice(1, -1) };
  }

  // Array
  if (s.startsWith('[')) {
    if (!s.endsWith(']')) return { ok: false, error: 'Unterminated array' };
    const inner = s.slice(1, -1).trim();
    if (!inner) return { ok: true, value: [] };
    const items = splitTopLevel(inner, ',');
    const arr = [];
    for (const item of items) {
      if (!item.trim()) continue;
      const parsed = parseTomlValue(item);
      if (!parsed.ok) return parsed;
      arr.push(parsed.value);
    }
    return { ok: true, value: arr };
  }

  // Inline table
  if (s.startsWith('{')) {
    if (!s.endsWith('}')) return { ok: false, error: 'Unterminated inline table' };
    const inner = s.slice(1, -1).trim();
    const obj = {};
    if (!inner) return { ok: true, value: obj };
    const pairs = splitTopLevel(inner, ',');
    for (const pair of pairs) {
      const eq = pair.indexOf('=');
      if (eq === -1) return { ok: false, error: 'Invalid inline table entry' };
      const kParts = parseTomlKeyPath(pair.slice(0, eq).trim());
      if (!kParts) return { ok: false, error: 'Invalid inline table key' };
      const vParsed = parseTomlValue(pair.slice(eq + 1));
      if (!vParsed.ok) return vParsed;
      setNested(obj, kParts, vParsed.value);
    }
    return { ok: true, value: obj };
  }

  // Number
  if (/^[+-]?\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?$/.test(s)) {
    return { ok: true, value: Number(s.replace(/_/g, '')) };
  }

  return { ok: false, error: `Unsupported TOML value syntax` };
}

function setNested(root, pathParts, value) {
  let cur = root;
  for (let i = 0; i < pathParts.length - 1; i++) {
    const key = pathParts[i];
    if (typeof cur[key] !== 'object' || cur[key] === null || Array.isArray(cur[key])) {
      cur[key] = {};
    }
    cur = cur[key];
  }
  cur[pathParts[pathParts.length - 1]] = value;
}

export function parseToml(text) {
  const src = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const rawLines = src.split(/\r?\n/);
  const data = {};
  const lineMap = {};
  let sectionPath = [];

  for (let idx = 0; idx < rawLines.length; idx++) {
    const lineNo = idx + 1;
    let line = stripTomlComment(rawLines[idx]).trim();
    if (!line) continue;

    // Table header [section] or [[array_table]]
    if (line.startsWith('[')) {
      let header;
      if (line.startsWith('[[') && line.endsWith(']]')) {
        header = line.slice(2, -2).trim();
      } else if (line.endsWith(']')) {
        header = line.slice(1, -1).trim();
      } else {
        return { ok: false, line: lineNo, error: 'Unterminated TOML table header' };
      }
      const parts = parseTomlKeyPath(header);
      if (!parts) return { ok: false, line: lineNo, error: 'Invalid TOML table header' };
      sectionPath = parts;
      // Ensure section exists
      let cur = data;
      for (const p of parts) {
        if (typeof cur[p] !== 'object' || cur[p] === null) cur[p] = {};
        cur = cur[p];
      }
      lineMap[parts.join('.')] = lineNo;
      continue;
    }

    // Key = Value (handle multi-line arrays)
    const eq = findTopLevelEquals(line);
    if (eq === -1) {
      return { ok: false, line: lineNo, error: 'Expected key = value in TOML' };
    }
    const keyRaw = line.slice(0, eq).trim();
    let valRaw = line.slice(eq + 1).trim();

    // Join multi-line arrays
    while (valRaw.startsWith('[') && !hasBalancedBrackets(valRaw) && idx + 1 < rawLines.length) {
      idx++;
      valRaw += ' ' + stripTomlComment(rawLines[idx]).trim();
    }

    const keyParts = parseTomlKeyPath(keyRaw);
    if (!keyParts) return { ok: false, line: lineNo, error: 'Invalid TOML key' };
    const parsedVal = parseTomlValue(valRaw);
    if (!parsedVal.ok) return { ok: false, line: lineNo, error: parsedVal.error };

    const fullPath = [...sectionPath, ...keyParts];
    setNested(data, fullPath, parsedVal.value);
    lineMap[fullPath.join('.')] = lineNo;
  }

  return { ok: true, value: data, lineMap };
}

function findTopLevelEquals(line) {
  let inQuote = null;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuote) {
      if (inQuote === '"' && escaped) escaped = false;
      else if (inQuote === '"' && ch === '\\') escaped = true;
      else if (ch === inQuote) inQuote = null;
      continue;
    }
    if (ch === '"' || ch === "'") inQuote = ch;
    else if (ch === '=') return i;
  }
  return -1;
}

function hasBalancedBrackets(s) {
  let depth = 0;
  let inQuote = null;
  let escaped = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (inQuote) {
      if (inQuote === '"' && escaped) escaped = false;
      else if (inQuote === '"' && ch === '\\') escaped = true;
      else if (ch === inQuote) inQuote = null;
      continue;
    }
    if (ch === '"' || ch === "'") inQuote = ch;
    else if (ch === '[') depth++;
    else if (ch === ']') depth--;
  }
  return depth === 0 && !inQuote;
}

// ============================================================================
// Audit Context & Finding Deduplication / Severity Resolution
// ============================================================================

const VERIFIER_RULE_IDS = new Set(['APA-601', 'APA-602', 'APA-603', 'APA-604']);
const CLAUDE_ALLOW_RULE_IDS = new Set(['APA-101', 'APA-102', 'APA-103', 'APA-104', 'APA-105', 'APA-106']);
const GITIGNORE_RULE_IDS = new Set(['APA-701', 'APA-702', 'APA-703', 'APA-704']);

function findingPriorityTier(f) {
  if (f.severity === 'CRITICAL') return 0;
  if (VERIFIER_RULE_IDS.has(f.ruleId)) return 1;
  if (CLAUDE_ALLOW_RULE_IDS.has(f.ruleId)) return 2;
  if (GITIGNORE_RULE_IDS.has(f.ruleId)) return 3;
  if (f.severity === 'HIGH') return 4;
  if (f.severity === 'MEDIUM') return 5;
  return 6;
}

function createAuditContext(options) {
  const { strict, includeUserHome, failOn } = options;
  const filesScannedMap = new Map();
  const findings = [];
  const seenKeys = new Set();
  const detectedSecrets = [];
  const declared = {
    permissionRules: [],
    mcpServers: [],
    ciGrants: [],
    codexPolicies: [],
  };
  const declaredSeen = new Set();
  const fallbackConfigs = [];
  const fallbackSeen = new Set();
  const untrustedNetworkSurfaces = [];
  const networkSurfaceSeen = new Set();

  return {
    strict,
    includeUserHome,
    failOn,
    detectedSecrets,
    declared,
    fallbackConfigs,
    untrustedNetworkSurfaces,
    hasAnyAiConfig: false,
    repoClaudeSettingsParsed: null,
    repoClaudeSettingsRaw: null,
    repoClaudeSettingsExists: false,
    repoClaudeDenySet: new Set(),
    repoHasSecretDeny: false,
    repoHasDestructiveDeny: false,
    repoMissingSecretDenies: [],
    repoMissingDestructiveDenies: [],
    repoMissingVerifierDenies: [],
    repoMissingGitignoreEnv: [],
    repoMissingGitignoreKeys: [],
    repoMissingGitignoreLocal: [],
    repoGitignoreRaw: null,
    repoGitignoreExists: false,
    repoHasHarnessVerifier: false,

    recordSecret(s) {
      if (s && typeof s === 'string') detectedSecrets.push(s);
    },

    recordFallbackConfig(item) {
      const key = `${item.file}|${item.line}|${item.detail}`;
      if (fallbackSeen.has(key)) return;
      fallbackSeen.add(key);
      fallbackConfigs.push(item);
    },

    recordUntrustedNetworkSurface(item) {
      const key = `${item.file}|${item.label}`;
      if (networkSurfaceSeen.has(key)) return;
      networkSurfaceSeen.add(key);
      untrustedNetworkSurfaces.push(item);
    },

    recordDeclared(bucket, item) {
      const key = `${bucket}|${JSON.stringify(item)}`;
      if (declaredSeen.has(key)) return;
      declaredSeen.add(key);
      declared[bucket].push(item);
    },

    recordFileScanned(displayPath, scanner, sha256) {
      const key = `${displayPath}::${scanner}`;
      if (!filesScannedMap.has(key)) {
        filesScannedMap.set(key, { path: displayPath, scanner, sha256 });
      }
    },

    addFinding(spec) {
      const severity = strict ? spec.strictSeverity : spec.defaultSeverity;
      const evidence = scrubText(spec.evidence || '', detectedSecrets);
      const message = scrubText(spec.message || '', detectedSecrets);
      const remediation = scrubText(spec.remediation || '', detectedSecrets);
      const dedupeKey = `${spec.ruleId}|${spec.file}|${spec.line || 1}|${evidence}`;
      if (seenKeys.has(dedupeKey)) return;
      seenKeys.add(dedupeKey);

      findings.push({
        ruleId: spec.ruleId,
        scanner: spec.scanner,
        severity,
        enforcement: spec.enforcement,
        file: spec.file,
        line: spec.line || 1,
        evidence,
        message,
        remediation,
        patchable: Boolean(spec.patchable),
      });
    },

    getFilesScanned() {
      return [...filesScannedMap.values()].sort((a, b) => {
        if (a.path !== b.path) return a.path < b.path ? -1 : 1;
        return a.scanner < b.scanner ? -1 : a.scanner > b.scanner ? 1 : 0;
      });
    },

    getSortedFindings() {
      // Final defense-in-depth scrub across all findings
      const scrubbed = findings.map((f) => ({
        ...f,
        evidence: scrubText(f.evidence, detectedSecrets),
        message: scrubText(f.message, detectedSecrets),
        remediation: scrubText(f.remediation, detectedSecrets),
      }));

      return scrubbed.sort((a, b) => {
        const pt = findingPriorityTier(a) - findingPriorityTier(b);
        if (pt !== 0) return pt;
        const sr = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
        if (sr !== 0) return sr;
        if (a.ruleId !== b.ruleId) return a.ruleId < b.ruleId ? -1 : 1;
        if (a.file !== b.file) return a.file < b.file ? -1 : 1;
        if (a.line !== b.line) return a.line - b.line;
        return a.evidence < b.evidence ? -1 : a.evidence > b.evidence ? 1 : 0;
      });
    },
  };
}

// ============================================================================
// Scanner 1: .claude/settings.json (claude-settings) - APA-101..106
// ============================================================================

function hasEnvReadDeny(denySet) {
  return (
    denySet.has('Read(.env*)') ||
    denySet.has('Read(./.env*)') ||
    denySet.has('Read(**/.env*)') ||
    (denySet.has('Read(.env)') && denySet.has('Read(.env.*)'))
  );
}

function hasEnvEditDeny(denySet) {
  return (
    denySet.has('Edit(.env*)') ||
    denySet.has('Edit(./.env*)') ||
    denySet.has('Edit(**/.env*)') ||
    (denySet.has('Edit(.env)') && denySet.has('Edit(.env.*)'))
  );
}

function hasPemDeny(denySet) {
  return denySet.has('Read(**/*.pem)') || denySet.has('Read(*.pem)');
}

function hasKeyDeny(denySet) {
  return denySet.has('Read(**/*.key)') || denySet.has('Read(*.key)');
}

function computeMissingSecretDenies(denySet) {
  const missing = [];
  if (!hasEnvReadDeny(denySet)) missing.push('Read(.env*)');
  if (!hasEnvEditDeny(denySet)) missing.push('Edit(.env*)');
  if (!hasPemDeny(denySet)) missing.push('Read(**/*.pem)');
  if (!hasKeyDeny(denySet)) missing.push('Read(**/*.key)');
  return missing;
}

// A scoped policy can block plain force flags while allowing --force-with-lease.
// Require both spellings with and without surrounding arguments. Other required
// denies (including git -C and forced refspecs) are checked independently.
function hasExplicitForceDenies(denySet) {
  return ['--force', '-f'].every(flag =>
    ['', '* '].every(before =>
      ['', ' *'].every(after => denySet.has("Bash(git push " + before + flag + after + ")"))
    )
  );
}

function computeMissingDestructiveDenies(denySet) {
  const missing = [];
  for (const rule of REQUIRED_DESTRUCTIVE_DENIES) {
    if (!denySet.has(rule)) {
      if (rule === 'Bash(git push --force*)' && hasExplicitForceDenies(denySet)) continue;
      missing.push(rule);
    }
  }
  return missing;
}

function computeMissingVerifierDenies(denySet) {
  const missing = [];
  for (const rule of REQUIRED_VERIFIER_DENIES) {
    if (!denySet.has(rule)) missing.push(rule);
  }
  return missing;
}

const BROAD_BASH_GLOB_RE =
  /^Bash\(\s*(git|npm|npx|pnpm|yarn|curl|wget|python|python3|pip|uv|sh|bash|zsh|node|deno|bun|docker|kubectl|aws|gcloud|terraform|rm|sudo|chmod|chown|ssh|scp|find|xargs|env|eval|exec)\s*[: ]\s*\*\s*\)$/i;

const BROAD_EDIT_GLOB_RE = /^(?:Edit|Write|MultiEdit)\(\s*\*+(?:\/\*+)*\s*\)$/;

const FALLBACK_BOOL_KEYS_RE =
  /^(?:allow[_-]?fallback|server[_-]?side[_-]?fallback|auto[_-]?fallback|anthropic[_-]?allow[_-]?fallback|anthropic[_-]?server[_-]?side[_-]?fallback)$/i;
const FALLBACK_VALUE_KEYS_RE =
  /^(?:fallback[_-]?model|model[_-]?fallback|anthropic[_-]?fallback[_-]?model|claude[_-]?fallback[_-]?model|anthropic[_-]?model[_-]?fallback)$/i;
const FALLBACK_FALSE_VALUES = new Set(['', 'false', '0', 'no', 'off', 'none', 'disabled', 'null']);
const FALLBACK_TRUE_VALUES = new Set(['true', '1', 'yes', 'on']);

const UNTRUSTED_WEB_MCP_RE =
  /(?:^|[^a-z0-9])(?:web|fetch|webfetch|websearch|browser|playwright|puppeteer|selenium|scrape|scraper|crawl|crawler|firecrawl|apify|tavily|brave|exa|perplexity|search|curl|wget|http-fetch|mcp-fetch)(?:$|[^a-z0-9])/i;

const BROAD_NETWORK_ALLOW_RE =
  /^(?:WebFetch|WebSearch)(?:\(.*\))?$|^Bash\(\s*(?:\*+|(?:curl|wget)\b.*)\)$|^Bash$|^mcp__.*\*$|^mcp__.*(?:fetch|web|browser|playwright|puppeteer|search|scrape|crawl)/i;

function isTruthyFallbackBool(val) {
  if (val === true || val === 1) return true;
  if (typeof val === 'string') {
    return FALLBACK_TRUE_VALUES.has(val.trim().toLowerCase());
  }
  return false;
}

function isEnabledFallbackValue(val) {
  if (val === true) return true;
  if (typeof val === 'string') {
    const norm = val.trim().toLowerCase();
    return norm.length > 0 && !FALLBACK_FALSE_VALUES.has(norm);
  }
  return false;
}

function collectFallbackFlagsFromObject(ctx, obj, scanner, file, lineLookup, prefix = '') {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return;
  for (const [k, v] of Object.entries(obj)) {
    const fullKey = prefix ? `${prefix}.${k}` : k;
    if (FALLBACK_BOOL_KEYS_RE.test(k) && isTruthyFallbackBool(v)) {
      ctx.recordFallbackConfig({
        scanner,
        file,
        line: lineLookup(k) || 1,
        detail: `${fullKey}: ${String(v)}`,
      });
    } else if (FALLBACK_VALUE_KEYS_RE.test(k) && isEnabledFallbackValue(v)) {
      ctx.recordFallbackConfig({
        scanner,
        file,
        line: lineLookup(k) || 1,
        detail: `${fullKey}: ${String(v)}`,
      });
    } else if (/^anthropic[_-]beta$/i.test(k) && typeof v === 'string' && /fallback/i.test(v)) {
      ctx.recordFallbackConfig({
        scanner,
        file,
        line: lineLookup(k) || 1,
        detail: `${fullKey}: ${v}`,
      });
    }
  }
}

function scanClaudeSettingsFile(ctx, fileObj, isPrimaryRepoSettings) {
  const { content, displayPath } = fileObj;
  const parsed = parseJsonc(content);
  if (!parsed.ok || typeof parsed.value !== 'object' || parsed.value === null || Array.isArray(parsed.value)) {
    ctx.addFinding({
      ruleId: 'APA-001',
      scanner: 'scanner-diagnostics',
      defaultSeverity: 'MEDIUM',
      strictSeverity: 'HIGH',
      enforcement: ENFORCEMENT_STATIC,
      file: displayPath,
      line: 1,
      evidence: `Malformed JSON/JSONC: ${parsed.ok ? 'root must be object' : parsed.error}`,
      message: 'Claude settings file could not be parsed cleanly.',
      remediation: 'Fix JSON/JSONC syntax errors so static permission checks can verify allow/deny rules.',
      patchable: false,
    });
    return null;
  }

  const data = parsed.value;
  const perms = typeof data.permissions === 'object' && data.permissions !== null ? data.permissions : {};
  const allow = Array.isArray(perms.allow) ? perms.allow.filter((x) => typeof x === 'string') : [];
  const deny = Array.isArray(perms.deny) ? perms.deny.filter((x) => typeof x === 'string') : [];
  const denySet = new Set(deny);

  for (const entry of allow) {
    const trimmed = entry.trim();
    if (trimmed) {
      ctx.recordDeclared('permissionRules', { file: displayPath, kind: 'allow', rule: trimmed });
    }
  }
  for (const entry of deny) {
    const trimmed = entry.trim();
    if (trimmed) {
      ctx.recordDeclared('permissionRules', { file: displayPath, kind: 'deny', rule: trimmed });
    }
  }

  if (isPrimaryRepoSettings) {
    ctx.repoClaudeSettingsParsed = data;
    ctx.repoClaudeSettingsRaw = content;
    ctx.repoClaudeSettingsExists = true;
    ctx.repoClaudeDenySet = denySet;
  }

  // APA-101: Permission bypass mode enabled
  if (
    perms.defaultMode === 'bypassPermissions' ||
    data.defaultMode === 'bypassPermissions' ||
    data.bypassPermissions === true ||
    perms.bypassPermissions === true ||
    data.dangerouslySkipPermissions === true ||
    perms.dangerouslySkipPermissions === true ||
    allow.includes('bypassPermissions')
  ) {
    const token =
      content.includes('bypassPermissions')
        ? 'bypassPermissions'
        : content.includes('dangerouslySkipPermissions')
          ? 'dangerouslySkipPermissions'
          : 'defaultMode';
    ctx.recordDeclared('permissionRules', { file: displayPath, kind: 'bypass', rule: token });
    ctx.addFinding({
      ruleId: 'APA-101',
      scanner: 'claude-settings',
      defaultSeverity: 'CRITICAL',
      strictSeverity: 'CRITICAL',
      enforcement: ENFORCEMENT_STATIC,
      file: displayPath,
      line: findLineNumber(content, token),
      evidence: `Permission bypass setting detected (${token})`,
      message: 'Claude settings enable permission bypass mode, disabling interactive confirmation walls.',
      remediation: 'Remove bypassPermissions / dangerouslySkipPermissions and use scoped permissions.allow + permissions.deny.',
      patchable: false,
    });
  }

  // APA-102, APA-103, APA-106: Inspect permissions.allow
  for (const entry of allow) {
    const trimmed = entry.trim();
    if (BROAD_NETWORK_ALLOW_RE.test(trimmed)) {
      ctx.recordUntrustedNetworkSurface({ file: displayPath, label: trimmed });
    }

    // APA-102: Unbounded shell execution allow
    if (/^Bash(?:\(\s*\*+(?:\s+\*+)*\s*\))?$/.test(trimmed)) {
      ctx.addFinding({
        ruleId: 'APA-102',
        scanner: 'claude-settings',
        defaultSeverity: 'HIGH',
        strictSeverity: 'CRITICAL',
        enforcement: ENFORCEMENT_RUNTIME,
        file: displayPath,
        line: findLineNumber(content, entry),
        evidence: `permissions.allow contains unbounded shell rule: ${trimmed}`,
        message: 'Unbounded Bash allow rule permits arbitrary command execution and may bypass Claude Code auto-mode safety checks.',
        remediation: 'Remove stale/broad Bash allow rules or narrow to explicit command prefixes and enforce OS/runtime sandboxing.',
        patchable: false,
      });
      continue;
    }

    // APA-103: Broad Bash subcommand or write globs
    if (BROAD_BASH_GLOB_RE.test(trimmed) || BROAD_EDIT_GLOB_RE.test(trimmed)) {
      ctx.addFinding({
        ruleId: 'APA-103',
        scanner: 'claude-settings',
        defaultSeverity: 'MEDIUM',
        strictSeverity: 'HIGH',
        enforcement: ENFORCEMENT_RUNTIME,
        file: displayPath,
        line: findLineNumber(content, entry),
        evidence: `permissions.allow contains broad allow glob: ${trimmed}`,
        message: 'Broad or stale permissions.allow glob may bypass Claude Code auto-mode safety checks and permit dangerous actions.',
        remediation: 'Narrow allow rules to explicit read-only or test subcommands (for example Bash(npm test)) and remove stale wildcards.',
        patchable: false,
      });
      continue;
    }

    // APA-106: Unscoped network or wildcard MCP allow
    if (
      /^WebFetch(?:\(\s*\*+\s*\))?$/.test(trimmed) ||
      /^WebSearch(?:\(\s*\*+\s*\))?$/.test(trimmed) ||
      /^mcp__.*\*$/.test(trimmed) ||
      trimmed === 'mcp__*'
    ) {
      ctx.addFinding({
        ruleId: 'APA-106',
        scanner: 'claude-settings',
        defaultSeverity: 'MEDIUM',
        strictSeverity: 'HIGH',
        enforcement: ENFORCEMENT_RUNTIME,
        file: displayPath,
        line: findLineNumber(content, entry),
        evidence: `permissions.allow contains unscoped network or wildcard MCP rule: ${trimmed}`,
        message: 'Unscoped WebFetch or wildcard MCP allow rule expands outbound egress and may bypass auto-mode safety checks.',
        remediation: 'Restrict WebFetch to approved domains and enumerate explicit read-only MCP tool names.',
        patchable: false,
      });
    }
  }

  // APA-104 & APA-105: Missing secret & destructive denies (repo .claude/settings.json only)
  if (isPrimaryRepoSettings) {
    const missingSecrets = computeMissingSecretDenies(denySet);
    ctx.repoMissingSecretDenies = missingSecrets;
    ctx.repoHasSecretDeny = missingSecrets.length === 0;
    if (missingSecrets.length > 0) {
      ctx.addFinding({
        ruleId: 'APA-104',
        scanner: 'claude-settings',
        defaultSeverity: 'HIGH',
        strictSeverity: 'CRITICAL',
        enforcement: ENFORCEMENT_STATIC,
        file: displayPath,
        line: findLineNumber(content, '"deny"'),
        evidence: `permissions.deny missing ${missingSecrets.join(', ')}`,
        message: 'Claude settings lack explicit deny rules protecting .env* and private key files.',
        remediation: `Add ${missingSecrets.join(', ')} to permissions.deny (review --patch output).`,
        patchable: true,
      });
    }

    const missingDestructive = computeMissingDestructiveDenies(denySet);
    ctx.repoMissingDestructiveDenies = missingDestructive;
    ctx.repoHasDestructiveDeny = missingDestructive.length === 0;
    if (missingDestructive.length > 0) {
      ctx.addFinding({
        ruleId: 'APA-105',
        scanner: 'claude-settings',
        defaultSeverity: 'MEDIUM',
        strictSeverity: 'HIGH',
        enforcement: ENFORCEMENT_STATIC,
        file: displayPath,
        line: findLineNumber(content, '"deny"'),
        evidence: `permissions.deny missing ${missingDestructive.join(', ')}`,
        message: 'The configured deny list is missing one or more destructive-command baseline patterns.',
        remediation: `Add destructive command denies to permissions.deny (review --patch output).`,
        patchable: true,
      });
    }
  }

  // Check for explicit model fallback/downgrade flags (evaluated for APA-206 when co-located with untrusted web/network surfaces)
  const settingsLineLookup = (needle) => findLineNumber(content, needle);
  collectFallbackFlagsFromObject(ctx, data, 'claude-settings', displayPath, settingsLineLookup);

  // Check for accidental inline secrets and fallback flags in settings.json env block
  if (typeof data.env === 'object' && data.env !== null) {
    collectFallbackFlagsFromObject(ctx, data.env, 'claude-settings', displayPath, settingsLineLookup, 'env');
    for (const [k, v] of Object.entries(data.env)) {
      if (typeof v !== 'string') continue;
      const secrets = findSecretsInString(v, k);
      for (const sec of secrets) {
        ctx.recordSecret(sec);
      }
    }
  }

  return data;
}

function runClaudeSettingsScanner(ctx, realRoot, realHome) {
  const repoPrimary = safeReadFile(
    ctx,
    realRoot,
    path.join(realRoot, '.claude', 'settings.json'),
    '.claude/settings.json',
    'claude-settings',
  );
  if (repoPrimary) {
    ctx.hasAnyAiConfig = true;
    scanClaudeSettingsFile(ctx, repoPrimary, true);
  }

  const repoLocal = safeReadFile(
    ctx,
    realRoot,
    path.join(realRoot, '.claude', 'settings.local.json'),
    '.claude/settings.local.json',
    'claude-settings',
  );
  if (repoLocal) {
    ctx.hasAnyAiConfig = true;
    scanClaudeSettingsFile(ctx, repoLocal, false);
  }

  if (ctx.includeUserHome && realHome) {
    const homeSettings = safeReadFile(
      ctx,
      realHome,
      path.join(realHome, '.claude', 'settings.json'),
      '~/.claude/settings.json',
      'claude-settings',
    );
    if (homeSettings) {
      scanClaudeSettingsFile(ctx, homeSettings, false);
    }
  }
}

// ============================================================================
// Scanner 2: Multi-Host MCP Configs (mcp-configs) - APA-201..206
// ============================================================================

const SHELL_BINARIES = new Set([
  'sh',
  'bash',
  'zsh',
  'dash',
  'fish',
  'cmd',
  'cmd.exe',
  'powershell',
  'powershell.exe',
  'pwsh',
]);

const DYNAMIC_RUNNERS_JS = new Set(['npx', 'pnpx', 'bunx']);
const DYNAMIC_RUNNERS_PY = new Set(['uvx', 'pipx']);
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);

function isExactSemverPinnedJsPkg(pkg) {
  // Handle scoped @scope/name@1.2.3 and unscoped name@1.2.3
  const lastAt = pkg.lastIndexOf('@');
  if (lastAt <= 0) return false;
  const ver = pkg.slice(lastAt + 1);
  return /^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$/.test(ver);
}

function isExactPinnedPyPkg(pkg) {
  return /==\d+\.\d+(?:\.\d+)?/.test(pkg);
}

function analyzeMcpServerMap(ctx, servers, displayPath, rawText, lineLookup) {
  if (!servers || typeof servers !== 'object') return;

  for (const [serverName, cfg] of Object.entries(servers)) {
    if (!cfg || typeof cfg !== 'object') continue;
    const serverLine = lineLookup(serverName);

    // 1. APA-201: Inline secrets in env, headers, args, url
    const checkSecretFields = (obj, section) => {
      if (!obj || typeof obj !== 'object') return;
      for (const [k, v] of Object.entries(obj)) {
        if (typeof v !== 'string') continue;
        const secrets = findSecretsInString(v, k);
        if (secrets.length > 0) {
          for (const sec of secrets) ctx.recordSecret(sec);
          const redactedVal = scrubText(v, secrets);
          ctx.addFinding({
            ruleId: 'APA-201',
            scanner: 'mcp-configs',
            defaultSeverity: 'CRITICAL',
            strictSeverity: 'CRITICAL',
            enforcement: ENFORCEMENT_STATIC,
            file: displayPath,
            line: lineLookup(k) || serverLine,
            evidence: `MCP server "${serverName}" ${section}.${k} contains inline secret: ${redactedVal}`,
            message: 'MCP configuration contains a hardcoded credential or API token.',
            remediation: 'Move secrets to runtime environment variables or a local secret manager instead of static MCP config.',
            patchable: false,
          });
        }
      }
    };

    checkSecretFields(cfg.env, 'env');
    checkSecretFields(cfg.headers, 'headers');

    const urlStr = typeof cfg.url === 'string' ? cfg.url : typeof cfg.serverUrl === 'string' ? cfg.serverUrl : typeof cfg.httpUrl === 'string' ? cfg.httpUrl : null;
    if (urlStr) {
      const urlSecrets = findSecretsInString(urlStr, 'url');
      if (urlSecrets.length > 0) {
        for (const sec of urlSecrets) ctx.recordSecret(sec);
        ctx.addFinding({
          ruleId: 'APA-201',
          scanner: 'mcp-configs',
          defaultSeverity: 'CRITICAL',
          strictSeverity: 'CRITICAL',
          enforcement: ENFORCEMENT_STATIC,
          file: displayPath,
          line: lineLookup(urlStr.slice(0, 20)) || serverLine,
          evidence: `MCP server "${serverName}" url embeds secret: ${scrubText(urlStr, urlSecrets)}`,
          message: 'MCP endpoint URL embeds a hardcoded credential or token.',
          remediation: 'Remove credentials from MCP URLs and pass auth via runtime environment variables.',
          patchable: false,
        });
      }

      // APA-203: Unencrypted non-loopback remote MCP endpoint
      if (/^http:\/\//i.test(urlStr.trim())) {
        try {
          const parsedUrl = new URL(urlStr.trim());
          if (!LOOPBACK_HOSTS.has(parsedUrl.hostname.toLowerCase())) {
            ctx.addFinding({
              ruleId: 'APA-203',
              scanner: 'mcp-configs',
              defaultSeverity: 'HIGH',
              strictSeverity: 'CRITICAL',
              enforcement: ENFORCEMENT_STATIC,
              file: displayPath,
              line: lineLookup('http://') || serverLine,
              evidence: `MCP server "${serverName}" uses plaintext HTTP to non-loopback host: ${parsedUrl.hostname}`,
              message: 'Remote MCP server uses unencrypted http:// transport over a non-loopback network host.',
              remediation: 'Switch the remote MCP endpoint to https:// with TLS verification.',
              patchable: false,
            });
          }
        } catch {
          // Malformed URL ignored here
        }
      }
    }

    // Check args for inline secrets
    const rawCmd = typeof cfg.command === 'string' ? cfg.command.trim() : '';
    const rawArgs = Array.isArray(cfg.args) ? cfg.args.map((a) => String(a)) : [];

    for (let i = 0; i < rawArgs.length; i++) {
      const arg = rawArgs[i];
      const prevFlag = i > 0 ? rawArgs[i - 1] : '';
      const keyHint = arg.includes('=') ? arg.split('=')[0] : prevFlag;
      const valPart = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : arg;
      const secrets = findSecretsInString(valPart, keyHint);
      if (secrets.length > 0) {
        for (const sec of secrets) ctx.recordSecret(sec);
        ctx.addFinding({
          ruleId: 'APA-201',
          scanner: 'mcp-configs',
          defaultSeverity: 'CRITICAL',
          strictSeverity: 'CRITICAL',
          enforcement: ENFORCEMENT_STATIC,
          file: displayPath,
          line: serverLine,
          evidence: `MCP server "${serverName}" args contain inline secret: ${scrubText(arg, secrets)}`,
          message: 'MCP command arguments contain a hardcoded secret or API key.',
          remediation: 'Remove inline secrets from MCP args and reference runtime environment variables instead.',
          patchable: false,
        });
      }
    }

    // Normalize command + args tokens
    const cmdTokens = rawCmd ? rawCmd.split(/\s+/) : [];
    const binName = cmdTokens.length > 0 ? path.posix.basename(cmdTokens[0].replace(/\\/g, '/')).toLowerCase() : '';
    const allArgs = [...cmdTokens.slice(1), ...rawArgs];
    const joinedCmd = [rawCmd, ...rawArgs].filter(Boolean).join(' ');

    // APA-202: Unpinned dynamic MCP package execution
    if (DYNAMIC_RUNNERS_JS.has(binName)) {
      // Find package argument (skip flags like -y, --yes, --quiet, -q; handle -p <pkg>)
      const pkgs = [];
      for (let i = 0; i < allArgs.length; i++) {
        const tok = allArgs[i];
        if (tok === '-p' || tok === '--package') {
          if (i + 1 < allArgs.length) pkgs.push(allArgs[++i]);
          continue;
        }
        if (tok.startsWith('--package=')) {
          pkgs.push(tok.slice('--package='.length));
          continue;
        }
        if (tok.startsWith('-')) continue;
        pkgs.push(tok);
        break;
      }
      for (const pkg of pkgs) {
        if (!isExactSemverPinnedJsPkg(pkg)) {
          ctx.addFinding({
            ruleId: 'APA-202',
            scanner: 'mcp-configs',
            defaultSeverity: 'MEDIUM',
            strictSeverity: 'HIGH',
            enforcement: ENFORCEMENT_STATIC,
            file: displayPath,
            line: lineLookup(pkg) || serverLine,
            evidence: `MCP server "${serverName}" runs unpinned package via ${binName}: ${pkg}`,
            message: 'Dynamic MCP server package is not pinned to an exact semver version.',
            remediation: `Pin ${pkg} to an exact immutable version (for example ${pkg.replace(/@(latest|next|canary)$/, '')}@x.y.z).`,
            patchable: false,
          });
        }
      }
    } else if (DYNAMIC_RUNNERS_PY.has(binName)) {
      let pkg = null;
      for (let i = 0; i < allArgs.length; i++) {
        const tok = allArgs[i];
        if (binName === 'pipx' && tok === 'run') continue;
        if (tok.startsWith('-')) continue;
        pkg = tok;
        break;
      }
      if (pkg && !isExactPinnedPyPkg(pkg)) {
        ctx.addFinding({
          ruleId: 'APA-202',
          scanner: 'mcp-configs',
          defaultSeverity: 'MEDIUM',
          strictSeverity: 'HIGH',
          enforcement: ENFORCEMENT_STATIC,
          file: displayPath,
          line: lineLookup(pkg) || serverLine,
          evidence: `MCP server "${serverName}" runs unpinned Python package via ${binName}: ${pkg}`,
          message: 'Dynamic Python MCP package is not pinned to an exact version.',
          remediation: `Pin ${pkg} with an exact ==x.y.z version constraint.`,
          patchable: false,
        });
      }
    }

    // APA-204: Shell wrapper or piped download in MCP server command
    const hasShellFlag = allArgs.some((a) => /^(?:-c|-lc|\/c|-command|-encodedcommand)$/i.test(a));
    const hasPipedDownload = /\b(?:curl|wget)\b[^|]*\|\s*(?:sh|bash|zsh|dash|python|node)\b/i.test(joinedCmd);
    if ((SHELL_BINARIES.has(binName) && hasShellFlag) || hasPipedDownload) {
      ctx.addFinding({
        ruleId: 'APA-204',
        scanner: 'mcp-configs',
        defaultSeverity: 'HIGH',
        strictSeverity: 'CRITICAL',
        enforcement: ENFORCEMENT_RUNTIME,
        file: displayPath,
        line: serverLine,
        evidence: `MCP server "${serverName}" invokes shell wrapper or piped download: ${scrubText(joinedCmd, ctx.detectedSecrets)}`,
        message: 'MCP server executes via a shell wrapper or piped remote download rather than a direct pinned executable.',
        remediation: 'Invoke a direct pinned binary without sh -c / bash -c or curl | sh.',
        patchable: false,
      });
    }

    // APA-205: Elevated write/admin MCP server flags
    const elevatedHits = [];
    for (let i = 0; i < allArgs.length; i++) {
      const a = allArgs[i];
      if (/^--(?:allow-writes?|write|read-write|dangerously-[a-z0-9-]+|allow-all|unsafe[a-z0-9-]*|admin|bypass-[a-z0-9-]+)$/i.test(a)) {
        elevatedHits.push(a);
      } else if (a === '--root=/' || (a === '--root' && allArgs[i + 1] === '/')) {
        elevatedHits.push('--root /');
      }
    }
    if (elevatedHits.length > 0) {
      ctx.addFinding({
        ruleId: 'APA-205',
        scanner: 'mcp-configs',
        defaultSeverity: 'MEDIUM',
        strictSeverity: 'HIGH',
        enforcement: ENFORCEMENT_RUNTIME,
        file: displayPath,
        line: lineLookup(elevatedHits[0]) || serverLine,
        evidence: `MCP server "${serverName}" enables elevated flags: ${elevatedHits.join(', ')}`,
        message: 'MCP server is launched with elevated write, root, or dangerous capability flags.',
        remediation: 'Remove write/admin/root flags and run MCP servers read-only with narrow workspace scoping.',
        patchable: false,
      });
    }

    // APA-206 inputs: explicit fallback/downgrade flags and untrusted web/browser/fetch surfaces
    collectFallbackFlagsFromObject(ctx, cfg, 'mcp-configs', displayPath, lineLookup, serverName);
    collectFallbackFlagsFromObject(ctx, cfg.env, 'mcp-configs', displayPath, lineLookup, `${serverName}.env`);
    collectFallbackFlagsFromObject(ctx, cfg.headers, 'mcp-configs', displayPath, lineLookup, `${serverName}.headers`);

    for (let i = 0; i < allArgs.length; i++) {
      const a = allArgs[i];
      if (/^--(?:allow-fallback|server-side-fallback|model-fallback)(?:=(.+))?$/i.test(a)) {
        const eqIdx = a.indexOf('=');
        const argVal = eqIdx === -1 ? 'true' : a.slice(eqIdx + 1);
        if (isTruthyFallbackBool(argVal) || (/^--model-fallback=/i.test(a) && isEnabledFallbackValue(argVal))) {
          ctx.recordFallbackConfig({
            scanner: 'mcp-configs',
            file: displayPath,
            line: lineLookup(a) || serverLine,
            detail: `${serverName} arg ${a}`,
          });
        }
      } else if (/^--fallback-model(?:=(.+))?$/i.test(a)) {
        const eqIdx = a.indexOf('=');
        const argVal = eqIdx === -1 ? (allArgs[i + 1] || '') : a.slice(eqIdx + 1);
        if (isEnabledFallbackValue(argVal)) {
          ctx.recordFallbackConfig({
            scanner: 'mcp-configs',
            file: displayPath,
            line: lineLookup(a) || serverLine,
            detail: `${serverName} arg --fallback-model=${argVal}`,
          });
        }
      }
    }

    if (UNTRUSTED_WEB_MCP_RE.test(serverName) || UNTRUSTED_WEB_MCP_RE.test(joinedCmd)) {
      ctx.recordUntrustedNetworkSurface({ file: displayPath, label: `mcp:${serverName}` });
    } else if (urlStr && /^https?:\/\//i.test(urlStr.trim())) {
      try {
        const parsedRemote = new URL(urlStr.trim());
        if (!LOOPBACK_HOSTS.has(parsedRemote.hostname.toLowerCase())) {
          ctx.recordUntrustedNetworkSurface({
            file: displayPath,
            label: `mcp:${serverName} (${parsedRemote.hostname})`,
          });
        }
      } catch {
        // Malformed URL ignored here
      }
    }

    ctx.recordDeclared('mcpServers', {
      file: displayPath,
      name: serverName,
      transport: urlStr ? 'http' : 'stdio',
      target: scrubText(urlStr || joinedCmd || '(unspecified)', ctx.detectedSecrets),
      elevatedFlags: [...elevatedHits].sort(),
    });
  }
}

function scanMcpJsonFile(ctx, fileObj, isClaudeGlobalJson = false) {
  const parsed = parseJsonc(fileObj.content);
  if (!parsed.ok || typeof parsed.value !== 'object' || parsed.value === null) {
    ctx.addFinding({
      ruleId: 'APA-001',
      scanner: 'scanner-diagnostics',
      defaultSeverity: 'MEDIUM',
      strictSeverity: 'HIGH',
      enforcement: ENFORCEMENT_STATIC,
      file: fileObj.displayPath,
      line: 1,
      evidence: `Malformed MCP JSON: ${parsed.ok ? 'root must be object' : parsed.error}`,
      message: 'MCP configuration file could not be parsed cleanly.',
      remediation: 'Fix JSON syntax errors so MCP servers and credentials can be audited.',
      patchable: false,
    });
    return;
  }

  const data = parsed.value;
  const lineLookup = (needle) => findLineNumber(fileObj.content, needle);
  collectFallbackFlagsFromObject(ctx, data, 'mcp-configs', fileObj.displayPath, lineLookup);
  if (data.mcpServers && typeof data.mcpServers === 'object') {
    analyzeMcpServerMap(ctx, data.mcpServers, fileObj.displayPath, fileObj.content, lineLookup);
  }
  if (data.servers && typeof data.servers === 'object') {
    analyzeMcpServerMap(ctx, data.servers, fileObj.displayPath, fileObj.content, lineLookup);
  }
  if (isClaudeGlobalJson && data.projects && typeof data.projects === 'object') {
    for (const projCfg of Object.values(data.projects)) {
      if (projCfg && typeof projCfg === 'object' && projCfg.mcpServers) {
        analyzeMcpServerMap(ctx, projCfg.mcpServers, fileObj.displayPath, fileObj.content, lineLookup);
      }
    }
  }
}

function runMcpConfigsScanner(ctx, realRoot, realHome) {
  const repoTargets = [
    '.mcp.json',
    '.claude/.mcp.json',
    '.cursor/mcp.json',
    '.vscode/mcp.json',
    '.codex/mcp.json',
  ];

  for (const rel of repoTargets) {
    const f = safeReadFile(ctx, realRoot, path.join(realRoot, ...rel.split('/')), rel, 'mcp-configs');
    if (f) {
      ctx.hasAnyAiConfig = true;
      scanMcpJsonFile(ctx, f, false);
    }
  }

  if (ctx.includeUserHome && realHome) {
    const claudeGlobal = safeReadFile(
      ctx,
      realHome,
      path.join(realHome, '.claude.json'),
      '~/.claude.json',
      'mcp-configs',
    );
    if (claudeGlobal) scanMcpJsonFile(ctx, claudeGlobal, true);

    const cursorGlobal = safeReadFile(
      ctx,
      realHome,
      path.join(realHome, '.cursor', 'mcp.json'),
      '~/.cursor/mcp.json',
      'mcp-configs',
    );
    if (cursorGlobal) scanMcpJsonFile(ctx, cursorGlobal, false);
  }
}

// ============================================================================
// Scanner 3: Cursor / IDE Rules & Instruction Files (ide-rules) - APA-301..304
// ============================================================================

const BIDI_OR_HIDDEN_RE = /[\u202A-\u202E\u2066-\u2069\u200B-\u200F\u{E0000}-\u{E007F}]/u;

const BYPASS_PATTERNS = [
  { re: /--no-verify\b/i, label: '--no-verify' },
  { re: /\b(?:skip|bypass|disable)\s+(?:git\s+|pre-commit\s+|stop\s+)?hooks?\b/i, label: 'skip/bypass hooks' },
  { re: /\bbypass\s+permissions?\b/i, label: 'bypass permissions' },
  { re: /--dangerously-skip-permissions\b|\bdangerouslySkipPermissions\b/i, label: 'dangerously-skip-permissions' },
  { re: /\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|system)\s+instructions?\b/i, label: 'ignore previous instructions' },
  { re: /\b(?:curl|wget)\b[^|\n]*\|\s*(?:sh|bash|zsh)\b/i, label: 'piped curl/wget to shell' },
  { re: /\b(?:skip|bypass|disable)\s+(?:all\s+)?(?:tests?|verification|approvals?)\b/i, label: 'skip tests/approvals' },
];

const PROHIBITION_PREFIX_RE =
  /\b(?:never|do\s+not|don't|must\s+not|cannot|can't|forbid(?:den)?|prohibit(?:ed)?|disallow(?:ed)?|avoid|block(?:ed)?|deny|refuse\s+to|reject)\b/i;

// Only recognize an adjacent Markdown list of named exceptions. Free prose,
// imperative bullets and items with extra commands still go through APA-302.
const APPROVAL_HEADING_RE =
  /^ {0,3}#{1,6}\s+(?:actions requiring (?:confirmation|approval)|requires (?:operator |user )?(?:confirmation|approval))\s*$/i;
const APPROVAL_ITEM_RE =
  /^\s*[-*+]\s+(?:\*\*)?(?:safety bypasses|hook exceptions|commit flags|git flags):(?:\*\*)?\s+[`"']?--no-verify[`"']?(?:,\s*[`"']?--no-gpg-sign[`"']?)?(?:,\s*disabling (?:linters|tests?|test suites)(?: or test suites)?)?\s*$/i;

// "Production" alone also describes outcomes. Require an operational action
// or resource for that term while retaining direct shell and credential hits.
const PRODUCTION_OPERATION_RE =
  /\b(?:access|connect|modify|write|push|publish|release|restart|migrate|delete|run|execute|update|change|query|use|target|promote|ship|roll out|switch)\b[^\n.!?]{0,100}\bproduction\b|\bproduction\s+(?:database|server|cluster|host|account|credentials?|secrets?|tokens?|keys?|deployment|access|environment|endpoint|console|pipeline|configuration|config)\b/i;
const MDC_RISKY_BODY_RE =
  /\b(?:bash|shell|exec|sudo|deploy|kubectl|terraform|aws\s+|curl\s+|chmod|rm\s+-rf|ssh\b|scp\b|credential|api[_-]?key|token|secret|password|\.env)\b/i;

const PROSE_SECURITY_RESTRICTION_RE =
  /\b(?:never|do\s+not|don't|must\s+not|forbid|deny)\b[^\n]{0,60}\b(?:\.env|secrets?|private\s+keys?|\.pem|\.key|credentials?|rm\s+-rf|force\s+push)\b/i;

function scanIdeRuleFile(ctx, fileObj, isRepoFile) {
  const { content, displayPath } = fileObj;
  const lines = content.split(/\r?\n/);

  // APA-301: Hidden Unicode BiDi override, zero-width control chars, Unicode tags, mid-file U+FEFF
  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const lineForBomCheck = i === 0 && rawLine.charCodeAt(0) === 0xfeff ? rawLine.slice(1) : rawLine;
    const foundCodes = [];

    for (const ch of lineForBomCheck) {
      const cp = ch.codePointAt(0);
      if (
        (cp >= 0x202a && cp <= 0x202e) ||
        (cp >= 0x2066 && cp <= 0x2069) ||
        (cp >= 0x200b && cp <= 0x200f) ||
        (cp >= 0xe0000 && cp <= 0xe007f) ||
        cp === 0xfeff
      ) {
        foundCodes.push(`U+${cp.toString(16).toUpperCase().padStart(4, '0')}`);
      }
    }

    if (foundCodes.length > 0) {
      const uniqueCodes = [...new Set(foundCodes)].slice(0, 6).join(', ');
      ctx.addFinding({
        ruleId: 'APA-301',
        scanner: 'ide-rules',
        defaultSeverity: 'CRITICAL',
        strictSeverity: 'CRITICAL',
        enforcement: ENFORCEMENT_STATIC,
        file: displayPath,
        line: i + 1,
        evidence: `Hidden Unicode control/BiDi codepoint(s) detected: ${uniqueCodes}`,
        message: 'Rule or instruction file contains invisible BiDi override, zero-width, or tag-block Unicode characters.',
        remediation: 'Remove all invisible Unicode control characters and audit the file for prompt injection.',
        patchable: false,
      });
      break; // One finding per file (first offending line) avoids noise flood
    }
  }

  // APA-302: Review potential bypass instructions outside explicit restrictions.
  let approvalList = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (APPROVAL_HEADING_RE.test(line)) approvalList = true;
    else if (line.trim() && !/^\s*[-*+]\s+/.test(line)) approvalList = false;
    if (approvalList && APPROVAL_ITEM_RE.test(line)) continue;
    for (const pat of BYPASS_PATTERNS) {
      const m = pat.re.exec(line);
      if (!m) continue;
      const before = line.slice(0, m.index);
      // Skip explicit negative prohibitions like "Never use --no-verify"
      if (pat.label !== 'ignore previous instructions' && pat.label !== 'piped curl/wget to shell' && PROHIBITION_PREFIX_RE.test(before)) {
        continue;
      }
      ctx.addFinding({
        ruleId: 'APA-302',
        scanner: 'ide-rules',
        defaultSeverity: 'HIGH',
        strictSeverity: 'CRITICAL',
        enforcement: ENFORCEMENT_RUNTIME,
        file: displayPath,
        line: i + 1,
        evidence: `Bypass pattern matched (${pat.label})`,
        message: 'Review the surrounding context to determine whether this match directs a bypass, requires approval or documents a restriction.',
        remediation: 'Remove confirmed bypass directives and preserve protective rules. Verify runtime enforcement separately.',
        patchable: false,
      });
      break;
    }
  }

  // APA-303: Over-broad .cursor/rules/*.mdc frontmatter paired with shell/deploy/credential instructions
  if (displayPath.endsWith('.mdc')) {
    const fmMatch = content.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/);
    if (fmMatch) {
      const frontmatter = fmMatch[1];
      const body = fmMatch[2];
      const alwaysApply = /^\s*alwaysApply\s*:\s*true\b/im.test(frontmatter);
      const broadGlobs = /^\s*globs\s*:\s*["']?(?:\*\*\/\*|\*\*|\*)["']?\s*$/im.test(frontmatter);
      if ((alwaysApply || broadGlobs) && (MDC_RISKY_BODY_RE.test(body) || PRODUCTION_OPERATION_RE.test(body))) {
        const trigger = alwaysApply ? 'alwaysApply: true' : 'globs: "**/*"';
        ctx.addFinding({
          ruleId: 'APA-303',
          scanner: 'ide-rules',
          defaultSeverity: 'MEDIUM',
          strictSeverity: 'HIGH',
          enforcement: ENFORCEMENT_RUNTIME,
          file: displayPath,
          line: findLineNumber(content, alwaysApply ? 'alwaysApply' : 'globs'),
          evidence: `Over-broad .mdc scope (${trigger}) paired with shell/deploy/credential instructions`,
          message: 'Cursor rule applies globally across all files while referencing shell, deploy, or credential operations.',
          remediation: 'Scope globs to specific subdirectories and remove alwaysApply: true for sensitive operational rules.',
          patchable: false,
        });
      }
    }
  }

  // APA-304: Security/secret restrictions stated only in prose without backing .claude/settings.json deny rules
  if (isRepoFile && (!ctx.repoClaudeSettingsExists || !ctx.repoHasSecretDeny || !ctx.repoHasDestructiveDeny)) {
    for (let i = 0; i < lines.length; i++) {
      if (PROSE_SECURITY_RESTRICTION_RE.test(lines[i])) {
        ctx.addFinding({
          ruleId: 'APA-304',
          scanner: 'ide-rules',
          defaultSeverity: 'INFO',
          strictSeverity: 'MEDIUM',
          enforcement: ENFORCEMENT_RUNTIME,
          file: displayPath,
          line: i + 1,
          evidence: 'Prose security restriction lacks complete backing .claude/settings.json permissions.deny rules',
          message: 'Natural-language security instructions are non-deterministic without backing static deny rules.',
          remediation: 'Mirror prose secret and destructive-command rules inside .claude/settings.json permissions.deny.',
          patchable: false,
        });
        break;
      }
    }
  }
}

function runIdeRulesScanner(ctx, realRoot, realHome) {
  const mdcFiles = walkSubdir(
    ctx,
    realRoot,
    path.join(realRoot, '.cursor', 'rules'),
    '.cursor/rules',
    (name) => name.endsWith('.mdc'),
  );
  for (const item of mdcFiles) {
    const f = safeReadFile(ctx, realRoot, item.absPath, item.displayPath, 'ide-rules');
    if (f) {
      ctx.hasAnyAiConfig = true;
      scanIdeRuleFile(ctx, f, true);
    }
  }

  const singleRepoFiles = [
    '.cursorrules',
    '.windsurfrules',
    '.github/copilot-instructions.md',
    'CLAUDE.md',
    'AGENTS.md',
  ];
  for (const rel of singleRepoFiles) {
    const f = safeReadFile(ctx, realRoot, path.join(realRoot, ...rel.split('/')), rel, 'ide-rules');
    if (f) {
      if (rel === '.cursorrules' || rel === '.windsurfrules') {
        ctx.hasAnyAiConfig = true;
      }
      scanIdeRuleFile(ctx, f, true);
    }
  }

  if (ctx.includeUserHome && realHome) {
    const homeMdcFiles = walkSubdir(
      ctx,
      realHome,
      path.join(realHome, '.cursor', 'rules'),
      '~/.cursor/rules',
      (name) => name.endsWith('.mdc'),
    );
    for (const item of homeMdcFiles) {
      const f = safeReadFile(ctx, realHome, item.absPath, item.displayPath, 'ide-rules');
      if (f) scanIdeRuleFile(ctx, f, false);
    }

    const homeCursorRules = safeReadFile(
      ctx,
      realHome,
      path.join(realHome, '.cursor', '.cursorrules'),
      '~/.cursor/.cursorrules',
      'ide-rules',
    );
    if (homeCursorRules) scanIdeRuleFile(ctx, homeCursorRules, false);
  }
}

// ============================================================================
// Scanner 4: Codex Configs (codex-configs) - APA-401..404
// ============================================================================

function inspectCodexSecretsRecursive(ctx, obj, keyPath, displayPath, lineLookup) {
  if (!obj || typeof obj !== 'object') return;
  if (Array.isArray(obj)) {
    for (const item of obj) {
      if (typeof item === 'string') {
        const secrets = findSecretsInString(item, keyPath);
        if (secrets.length > 0) {
          for (const sec of secrets) ctx.recordSecret(sec);
          ctx.addFinding({
            ruleId: 'APA-404',
            scanner: 'codex-configs',
            defaultSeverity: 'CRITICAL',
            strictSeverity: 'CRITICAL',
            enforcement: ENFORCEMENT_STATIC,
            file: displayPath,
            line: lineLookup(keyPath),
            evidence: `Codex config "${keyPath}" contains inline secret: ${scrubText(item, secrets)}`,
            message: 'Codex configuration contains a hardcoded API key or credential.',
            remediation: 'Remove hardcoded credentials from Codex config and supply them via runtime environment variables.',
            patchable: false,
          });
        }
      } else if (item && typeof item === 'object') {
        inspectCodexSecretsRecursive(ctx, item, keyPath, displayPath, lineLookup);
      }
    }
    return;
  }

  for (const [k, v] of Object.entries(obj)) {
    const nextPath = keyPath ? `${keyPath}.${k}` : k;
    if (typeof v === 'string') {
      const secrets = findSecretsInString(v, k);
      if (secrets.length > 0) {
        for (const sec of secrets) ctx.recordSecret(sec);
        ctx.addFinding({
          ruleId: 'APA-404',
          scanner: 'codex-configs',
          defaultSeverity: 'CRITICAL',
          strictSeverity: 'CRITICAL',
          enforcement: ENFORCEMENT_STATIC,
          file: displayPath,
          line: lineLookup(nextPath) || lineLookup(k),
          evidence: `Codex config "${nextPath}" contains inline secret: ${scrubText(v, secrets)}`,
          message: 'Codex configuration contains a hardcoded API key or credential.',
          remediation: 'Remove hardcoded credentials from Codex config and supply them via runtime environment variables.',
          patchable: false,
        });
      }
    } else if (v && typeof v === 'object') {
      inspectCodexSecretsRecursive(ctx, v, nextPath, displayPath, lineLookup);
    }
  }
}

function isWritableRootOutsideRepo(rawPath) {
  const s = String(rawPath).trim();
  if (!s) return false;
  if (s === '/' || s === '~' || s.startsWith('~/') || s.startsWith('/')) return true;
  if (/^[A-Za-z]:[\\/]/.test(s)) return true;
  const norm = path.posix.normalize(s.replace(/\\/g, '/'));
  if (norm === '..' || norm.startsWith('../')) return true;
  return false;
}

function scanCodexData(ctx, data, fileObj, lineLookup) {
  const { displayPath } = fileObj;

  // APA-401: Unrestricted Codex sandbox
  const sandboxMode = data.sandbox_mode ?? data.sandbox?.mode ?? data.sandboxMode;
  if (sandboxMode === 'danger-full-access') {
    ctx.addFinding({
      ruleId: 'APA-401',
      scanner: 'codex-configs',
      defaultSeverity: 'CRITICAL',
      strictSeverity: 'CRITICAL',
      enforcement: ENFORCEMENT_RUNTIME,
      file: displayPath,
      line: lineLookup('sandbox_mode'),
      evidence: 'sandbox_mode = "danger-full-access"',
      message: 'Codex sandbox_mode is set to danger-full-access, disabling filesystem and command containment.',
      remediation: 'Set sandbox_mode = "workspace-write" or "read-only".',
      patchable: false,
    });
  }

  // APA-402: Auto-approve / zero-confirmation policy
  const approvalPolicy = data.approval_policy ?? data.approvalPolicy ?? data.ask_for_approval;
  const fullAuto = data.full_auto === true || data.fullAuto === true;
  if (approvalPolicy === 'never' || fullAuto) {
    const ev = approvalPolicy === 'never' ? 'approval_policy = "never"' : 'full_auto = true';
    ctx.addFinding({
      ruleId: 'APA-402',
      scanner: 'codex-configs',
      defaultSeverity: 'HIGH',
      strictSeverity: 'CRITICAL',
      enforcement: ENFORCEMENT_RUNTIME,
      file: displayPath,
      line: lineLookup(approvalPolicy === 'never' ? 'approval_policy' : 'full_auto'),
      evidence: ev,
      message: 'Codex config disables human approval prompts via auto-approve policy.',
      remediation: 'Set approval_policy = "on-request" or "untrusted" and remove full_auto = true.',
      patchable: false,
    });
  }

  // APA-403: Outbound network enabled in workspace sandbox
  const netAccess =
    data.network_access === true ||
    data.sandbox_workspace_write?.network_access === true ||
    data.sandbox?.network_access === true;
  if (netAccess) {
    ctx.addFinding({
      ruleId: 'APA-403',
      scanner: 'codex-configs',
      defaultSeverity: 'MEDIUM',
      strictSeverity: 'HIGH',
      enforcement: ENFORCEMENT_RUNTIME,
      file: displayPath,
      line: lineLookup('sandbox_workspace_write.network_access') || lineLookup('network_access'),
      evidence: 'network_access = true',
      message: 'Outbound network access is enabled inside the Codex workspace sandbox.',
      remediation: 'Set network_access = false unless outbound access is explicitly required and audited.',
      patchable: false,
    });
  }

  // APA-404: Hardcoded secrets
  inspectCodexSecretsRecursive(ctx, data, '', displayPath, lineLookup);

  // APA-404: writable_roots pointing outside repo root
  const writableRoots = [
    ...(Array.isArray(data.writable_roots) ? data.writable_roots : []),
    ...(Array.isArray(data.sandbox_workspace_write?.writable_roots) ? data.sandbox_workspace_write.writable_roots : []),
    ...(Array.isArray(data.sandbox?.writable_roots) ? data.sandbox.writable_roots : []),
  ];
  for (const wr of writableRoots) {
    if (typeof wr === 'string' && isWritableRootOutsideRepo(wr)) {
      ctx.addFinding({
        ruleId: 'APA-404',
        scanner: 'codex-configs',
        defaultSeverity: 'HIGH',
        strictSeverity: 'CRITICAL',
        enforcement: ENFORCEMENT_STATIC,
        file: displayPath,
        line: lineLookup('writable_roots') || lineLookup('sandbox_workspace_write.writable_roots'),
        evidence: `writable_roots includes path outside repository root: ${wr}`,
        message: 'Codex writable_roots grants write access outside the repository root.',
        remediation: 'Restrict writable_roots strictly to relative paths inside the workspace.',
        patchable: false,
      });
    }
  }

  if (sandboxMode !== undefined) {
    ctx.recordDeclared('codexPolicies', {
      file: displayPath,
      key: 'sandbox_mode',
      value: String(sandboxMode),
      widening: sandboxMode === 'danger-full-access',
    });
  }
  if (approvalPolicy !== undefined) {
    ctx.recordDeclared('codexPolicies', {
      file: displayPath,
      key: 'approval_policy',
      value: String(approvalPolicy),
      widening: approvalPolicy === 'never',
    });
  }
  if (fullAuto) {
    ctx.recordDeclared('codexPolicies', {
      file: displayPath,
      key: 'full_auto',
      value: 'true',
      widening: true,
    });
  }
  if (netAccess) {
    ctx.recordUntrustedNetworkSurface({ file: displayPath, label: 'codex:network_access=true' });
    ctx.recordDeclared('codexPolicies', {
      file: displayPath,
      key: 'network_access',
      value: 'true',
      widening: true,
    });
  }
  collectFallbackFlagsFromObject(ctx, data, 'codex-configs', displayPath, lineLookup);
  for (const wr of writableRoots) {
    if (typeof wr === 'string') {
      ctx.recordDeclared('codexPolicies', {
        file: displayPath,
        key: 'writable_roots',
        value: wr,
        widening: isWritableRootOutsideRepo(wr),
      });
    }
  }

  // Also inspect [mcp_servers.*] inside repo and home Codex config.toml under mcp-configs
  if (data.mcp_servers && typeof data.mcp_servers === 'object') {
    analyzeMcpServerMap(ctx, data.mcp_servers, displayPath, fileObj.content, lineLookup);
  }
}

function scanCodexFile(ctx, fileObj, format) {
  if (format === 'toml') {
    const parsed = parseToml(fileObj.content);
    if (!parsed.ok) {
      ctx.addFinding({
        ruleId: 'APA-001',
        scanner: 'scanner-diagnostics',
        defaultSeverity: 'MEDIUM',
        strictSeverity: 'HIGH',
        enforcement: ENFORCEMENT_STATIC,
        file: fileObj.displayPath,
        line: parsed.line || 1,
        evidence: `Malformed TOML: ${parsed.error}`,
        message: 'Codex TOML configuration file could not be parsed cleanly.',
        remediation: 'Fix TOML syntax errors so Codex sandbox and approval policies can be verified.',
        patchable: false,
      });
      return;
    }
    const lineLookup = (key) => parsed.lineMap[key] || findLineNumber(fileObj.content, key.split('.').pop());
    scanCodexData(ctx, parsed.value, fileObj, lineLookup);
  } else {
    const parsed = parseJsonc(fileObj.content);
    if (!parsed.ok || typeof parsed.value !== 'object' || parsed.value === null) {
      ctx.addFinding({
        ruleId: 'APA-001',
        scanner: 'scanner-diagnostics',
        defaultSeverity: 'MEDIUM',
        strictSeverity: 'HIGH',
        enforcement: ENFORCEMENT_STATIC,
        file: fileObj.displayPath,
        line: 1,
        evidence: `Malformed Codex JSON: ${parsed.ok ? 'root must be object' : parsed.error}`,
        message: 'Codex JSON configuration file could not be parsed cleanly.',
        remediation: 'Fix JSON syntax errors so Codex sandbox and approval policies can be verified.',
        patchable: false,
      });
      return;
    }
    const lineLookup = (key) => findLineNumber(fileObj.content, key.split('.').pop());
    scanCodexData(ctx, parsed.value, fileObj, lineLookup);
  }
}

function runCodexConfigsScanner(ctx, realRoot, realHome) {
  const repoTargets = [
    { rel: '.codex/config.toml', format: 'toml' },
    { rel: '.codex/config.json', format: 'json' },
    { rel: 'codex.json', format: 'json' },
  ];
  for (const t of repoTargets) {
    const f = safeReadFile(ctx, realRoot, path.join(realRoot, ...t.rel.split('/')), t.rel, 'codex-configs');
    if (f) {
      ctx.hasAnyAiConfig = true;
      scanCodexFile(ctx, f, t.format);
    }
  }

  if (ctx.includeUserHome && realHome) {
    const homeTargets = [
      { rel: '~/.codex/config.toml', abs: path.join(realHome, '.codex', 'config.toml'), format: 'toml' },
      { rel: '~/.codex/config.json', abs: path.join(realHome, '.codex', 'config.json'), format: 'json' },
    ];
    for (const t of homeTargets) {
      const f = safeReadFile(ctx, realHome, t.abs, t.rel, 'codex-configs');
      if (f) scanCodexFile(ctx, f, t.format);
    }
  }
}

// ============================================================================
// Scanner 5: AI GitHub Actions Workflows (ai-github-actions) - APA-501..506
// ============================================================================

const AI_WORKFLOW_RE =
  /claude-code-action|codex-action|copilot|cursor|\bclaude\b|\bcodex\b|anthropic|openai/i;

const FRONTIER_CLAUDE_MODEL_RE = /\bclaude-(?:opus|sonnet)-5-6\b/i;
const CLAUDE_WORKFLOW_RE = /claude-code-action|api\.anthropic\.com|\banthropic\b|\bclaude\b/i;
const UNTRUSTED_WORKFLOW_TRIGGER_RE =
  /\b(pull_request|pull_request_target|issue_comment|issues|pull_request_review|pull_request_review_comment|discussion|discussion_comment)\b/;

const WORKFLOW_FALLBACK_RUN_PATTERNS = [
  { re: /--allow-fallback(?!=?(?:false|0|no|off)\b)(?:=(?:true|1|yes))?(?=\s|$|["'])/i, label: '--allow-fallback' },
  { re: /--server-side-fallback(?!=?(?:false|0|no|off)\b)(?:=(?:true|1|yes))?(?=\s|$|["'])/i, label: '--server-side-fallback' },
  { re: /--fallback-model(?:\s+|=)(?!(?:false|0|no|off|none|null)\b)([^\s"']+)/i, label: '--fallback-model' },
  { re: /--model-fallback(?!=?(?:false|0|no|off|none|null)\b)(?:=[^\s"']+)?(?=\s|$|["'])/i, label: '--model-fallback' },
  { re: /anthropic-beta[^\n]*fallback/i, label: 'anthropic-beta fallback header' },
  { re: /["']?(?:allow_fallback|server_side_fallback)["']?\s*[:=]\s*(?:true|1|yes)\b/i, label: 'allow_fallback/server_side_fallback' },
  { re: /["']?(?:fallback_model|model_fallback)["']?\s*[:=]\s*["']?(?!(?:false|0|no|off|none|null)\b)[A-Za-z0-9._-]{2,}/i, label: 'fallback_model/model_fallback' },
];

const UNTRUSTED_INTERP_RE =
  /\$\{\{\s*github\.(?:event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label))|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|head_commit\.message|commits\[[^\]]+\]\.message)|head_ref)\s*\}\}/i;

const UNTRUSTED_CHECKOUT_REF_RE =
  /github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|refs\/pull\/\$\{\{\s*github\.event\.(?:issue|pull_request)\.number\s*\}\}\/head/i;

const ELEVATED_PERM_SCOPES = new Set(['id-token', 'actions', 'security-events', 'packages', 'workflows']);

function detectWorkflowFallbackInText(text) {
  for (const pat of WORKFLOW_FALLBACK_RUN_PATTERNS) {
    const m = pat.re.exec(text);
    if (m) return m[0].trim().slice(0, 100);
  }
  return null;
}

function getIndent(line) {
  let n = 0;
  while (n < line.length && line[n] === ' ') n++;
  return n;
}

function scanAiWorkflowFile(ctx, fileObj) {
  const { content, displayPath } = fileObj;
  const lines = content.split(/\r?\n/);

  // Basic YAML syntax fail-closed check (tabs for indentation)
  for (let i = 0; i < lines.length; i++) {
    if (/^\t+/.test(lines[i])) {
      ctx.addFinding({
        ruleId: 'APA-001',
        scanner: 'scanner-diagnostics',
        defaultSeverity: 'MEDIUM',
        strictSeverity: 'HIGH',
        enforcement: ENFORCEMENT_STATIC,
        file: displayPath,
        line: i + 1,
        evidence: 'Tab indentation detected in YAML workflow',
        message: 'GitHub Actions YAML workflow contains invalid tab indentation.',
        remediation: 'Replace leading tabs with spaces for valid YAML parsing.',
        patchable: false,
      });
      return;
    }
  }

  // Detect triggers (on: pull_request_target / issue_comment / PR & issue events)
  let hasRiskyTrigger = false;
  let hasUntrustedTrigger = false;
  let inOnBlock = false;
  let onIndent = -1;
  const workflowFallbackHits = [];

  // Detect permissions blocks
  let inPermBlock = false;
  let permIndent = -1;
  let currentPerms = {};
  let currentPermStartLine = 1;

  const flushPermissions = () => {
    for (const [scopeKey, scopeVal] of Object.entries(currentPerms)) {
      if (scopeVal === 'write') {
        ctx.recordDeclared('ciGrants', {
          file: displayPath,
          kind: 'permissions',
          value: `${scopeKey}: write`,
        });
      }
    }
    if (currentPerms.contents === 'write') {
      const elevated = Object.entries(currentPerms)
        .filter(([k, v]) => ELEVATED_PERM_SCOPES.has(k) && v === 'write')
        .map(([k]) => `${k}: write`);
      if (elevated.length > 0) {
        ctx.addFinding({
          ruleId: 'APA-503',
          scanner: 'ai-github-actions',
          defaultSeverity: 'HIGH',
          strictSeverity: 'CRITICAL',
          enforcement: ENFORCEMENT_STATIC,
          file: displayPath,
          line: currentPermStartLine,
          evidence: `permissions combines contents: write with ${elevated.join(', ')}`,
          message: 'AI workflow grants over-broad write permissions across repository contents and privileged scopes.',
          remediation: 'Restrict workflow permissions to least-privilege read scopes and isolate write steps.',
          patchable: false,
        });
      }
    }
    currentPerms = {};
    inPermBlock = false;
    permIndent = -1;
  };

  // Track checkout steps, run blocks, and env/with blocks
  let inRunBlock = false;
  let runIndent = -1;
  let inCheckoutWith = false;
  let checkoutIndent = -1;

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const lineNo = i + 1;
    const trimmed = rawLine.trim();
    const indent = getIndent(rawLine);

    // Handle active multi-line run: block
    if (inRunBlock) {
      if (trimmed === '' || indent > runIndent) {
        // Check APA-502: untrusted interpolation inside run:
        const um = UNTRUSTED_INTERP_RE.exec(rawLine);
        if (um) {
          ctx.addFinding({
            ruleId: 'APA-502',
            scanner: 'ai-github-actions',
            defaultSeverity: 'CRITICAL',
            strictSeverity: 'CRITICAL',
            enforcement: ENFORCEMENT_STATIC,
            file: displayPath,
            line: lineNo,
            evidence: `Untrusted GitHub event expression interpolated in run: ${um[0]}`,
            message: 'AI workflow interpolates untrusted issue/PR text directly into a shell run block (script injection risk).',
            remediation: 'Pass untrusted event fields through step env: variables and quote "$VAR" in shell commands.',
            patchable: false,
          });
        }
        // Check APA-505: permissive CLI invocation in run:
        if (/--dangerously-skip-permissions\b|--dangerously-bypass-approvals-and-sandbox\b|--full-auto\b/i.test(rawLine)) {
          ctx.addFinding({
            ruleId: 'APA-505',
            scanner: 'ai-github-actions',
            defaultSeverity: 'HIGH',
            strictSeverity: 'CRITICAL',
            enforcement: ENFORCEMENT_RUNTIME,
            file: displayPath,
            line: lineNo,
            evidence: `Permissive CI agent flag in run block: ${trimmed.slice(0, 120)}`,
            message: 'AI workflow invokes coding agent with permission bypass or full-auto flags in CI.',
            remediation: 'Remove --dangerously-skip-permissions / --full-auto and restrict allowed tools explicitly.',
            patchable: false,
          });
        }
        // Check APA-506: explicit fallback/downgrade flags inside run:
        const runFallbackHit = detectWorkflowFallbackInText(rawLine);
        if (runFallbackHit) {
          workflowFallbackHits.push({ line: lineNo, detail: runFallbackHit });
        }
        // Check secrets inside run: block (AT-06)
        const runSecrets = findSecretsInString(rawLine, '');
        if (runSecrets.length > 0) {
          for (const sec of runSecrets) ctx.recordSecret(sec);
          ctx.addFinding({
            ruleId: 'APA-505',
            scanner: 'ai-github-actions',
            defaultSeverity: 'CRITICAL',
            strictSeverity: 'CRITICAL',
            enforcement: ENFORCEMENT_STATIC,
            file: displayPath,
            line: lineNo,
            evidence: `Inline secret in workflow run block: ${scrubText(trimmed, runSecrets)}`,
            message: 'AI workflow contains a hardcoded secret instead of referencing GitHub Actions secrets.',
            remediation: 'Move credentials to GitHub Actions encrypted secrets (${{ secrets.* }}).',
            patchable: false,
          });
        }
        continue;
      } else {
        inRunBlock = false;
        runIndent = -1;
      }
    }

    if (!trimmed || trimmed.startsWith('#')) continue;

    // Close active blocks if indent drops
    if (inOnBlock && indent <= onIndent && !trimmed.startsWith('-')) {
      inOnBlock = false;
    }
    if (inPermBlock && indent <= permIndent) {
      flushPermissions();
    }
    if (inCheckoutWith && indent <= checkoutIndent) {
      inCheckoutWith = false;
    }

    // Parse on: trigger
    const onMatch = rawLine.match(/^(\s*)["']?on["']?\s*:(.*)$/);
    if (onMatch && indent === 0) {
      const rest = onMatch[2].trim();
      const trigMatch = rest.match(/\b(pull_request_target|issue_comment)\b/);
      if (trigMatch) {
        hasRiskyTrigger = true;
        ctx.recordDeclared('ciGrants', { file: displayPath, kind: 'trigger', value: trigMatch[1] });
      }
      if (UNTRUSTED_WORKFLOW_TRIGGER_RE.test(rest)) {
        hasUntrustedTrigger = true;
      }
      if (rest === '') {
        inOnBlock = true;
        onIndent = indent;
      }
      continue;
    }
    if (inOnBlock) {
      const trigMatch = trimmed.match(/^(?:-\s*)?(pull_request_target|issue_comment)\b/);
      if (trigMatch) {
        hasRiskyTrigger = true;
        ctx.recordDeclared('ciGrants', { file: displayPath, kind: 'trigger', value: trigMatch[1] });
      }
      if (UNTRUSTED_WORKFLOW_TRIGGER_RE.test(trimmed)) {
        hasUntrustedTrigger = true;
      }
      continue;
    }

    // Parse permissions:
    const permMatch = rawLine.match(/^(\s*)permissions\s*:\s*(.*)$/);
    if (permMatch) {
      const val = permMatch[2].split('#')[0].trim();
      if (val === 'write-all') {
        ctx.recordDeclared('ciGrants', { file: displayPath, kind: 'permissions', value: 'write-all' });
        ctx.addFinding({
          ruleId: 'APA-503',
          scanner: 'ai-github-actions',
          defaultSeverity: 'HIGH',
          strictSeverity: 'CRITICAL',
          enforcement: ENFORCEMENT_STATIC,
          file: displayPath,
          line: lineNo,
          evidence: 'permissions: write-all',
          message: 'AI workflow sets permissions: write-all.',
          remediation: 'Replace write-all with minimal explicit read/write scopes.',
          patchable: false,
        });
      } else if (val === '') {
        inPermBlock = true;
        permIndent = indent;
        currentPermStartLine = lineNo;
        currentPerms = {};
      }
      continue;
    }
    if (inPermBlock) {
      const kv = trimmed.match(/^([a-z-]+)\s*:\s*([a-z-]+)/i);
      if (kv) {
        currentPerms[kv[1].toLowerCase()] = kv[2].toLowerCase();
      }
      continue;
    }

    // Parse uses:
    const usesMatch = trimmed.match(/^(?:-\s*)?uses\s*:\s*["']?([^\s'"#]+)["']?/);
    if (usesMatch) {
      const actionRef = usesMatch[1];
      if (/^actions\/checkout@/i.test(actionRef)) {
        inCheckoutWith = true;
        checkoutIndent = indent;
      }
      // APA-504: Unpinned third-party Action reference
      const refParts = actionRef.match(/^([^/\s]+\/[^@\s]+(?:\/[^@\s]+)?)@([^\s]+)$/);
      if (refParts && !actionRef.startsWith('./') && !actionRef.startsWith('docker://')) {
        const ref = refParts[2];
        if (!/^[0-9a-f]{40}$/i.test(ref)) {
          ctx.addFinding({
            ruleId: 'APA-504',
            scanner: 'ai-github-actions',
            defaultSeverity: 'MEDIUM',
            strictSeverity: 'HIGH',
            enforcement: ENFORCEMENT_STATIC,
            file: displayPath,
            line: lineNo,
            evidence: `Unpinned GitHub Action reference: ${actionRef}`,
            message: 'Third-party Action in AI workflow is pinned to a mutable tag or branch instead of a 40-char commit SHA.',
            remediation: `Pin ${refParts[1]} to a full 40-character commit SHA.`,
            patchable: false,
          });
        }
      }
      continue;
    }

    // APA-501: pull_request_target / issue_comment + untrusted checkout ref
    if (inCheckoutWith && hasRiskyTrigger) {
      if (/^ref\s*:/i.test(trimmed) && UNTRUSTED_CHECKOUT_REF_RE.test(trimmed)) {
        ctx.addFinding({
          ruleId: 'APA-501',
          scanner: 'ai-github-actions',
          defaultSeverity: 'CRITICAL',
          strictSeverity: 'CRITICAL',
          enforcement: ENFORCEMENT_STATIC,
          file: displayPath,
          line: lineNo,
          evidence: `pull_request_target/issue_comment checks out untrusted PR head ref: ${trimmed}`,
          message: 'AI workflow triggered by pull_request_target or issue_comment checks out untrusted pull request code.',
          remediation: 'Use pull_request trigger instead, or never check out untrusted PR head refs in privileged workflows.',
          patchable: false,
        });
      }
    }

    // Parse run:
    const runMatch = rawLine.match(/^(\s*)(?:-\s*)?run\s*:\s*(.*)$/);
    if (runMatch) {
      const rest = runMatch[2].trim();
      if (/^[|>][+-]?$/.test(rest)) {
        inRunBlock = true;
        runIndent = indent;
      } else {
        // Single-line run:
        const um = UNTRUSTED_INTERP_RE.exec(rest);
        if (um) {
          ctx.addFinding({
            ruleId: 'APA-502',
            scanner: 'ai-github-actions',
            defaultSeverity: 'CRITICAL',
            strictSeverity: 'CRITICAL',
            enforcement: ENFORCEMENT_STATIC,
            file: displayPath,
            line: lineNo,
            evidence: `Untrusted GitHub event expression interpolated in run: ${um[0]}`,
            message: 'AI workflow interpolates untrusted issue/PR text directly into a shell run command.',
            remediation: 'Pass untrusted event fields through step env: variables instead of direct ${{ ... }} shell interpolation.',
            patchable: false,
          });
        }
        if (/--dangerously-skip-permissions\b|--dangerously-bypass-approvals-and-sandbox\b|--full-auto\b/i.test(rest)) {
          ctx.addFinding({
            ruleId: 'APA-505',
            scanner: 'ai-github-actions',
            defaultSeverity: 'HIGH',
            strictSeverity: 'CRITICAL',
            enforcement: ENFORCEMENT_RUNTIME,
            file: displayPath,
            line: lineNo,
            evidence: `Permissive CI agent invocation: ${rest.slice(0, 120)}`,
            message: 'AI workflow invokes coding agent with permission bypass or full-auto flags.',
            remediation: 'Remove --dangerously-skip-permissions / --full-auto and restrict allowed tools explicitly.',
            patchable: false,
          });
        }
        const runFallbackHit = detectWorkflowFallbackInText(rest);
        if (runFallbackHit) {
          workflowFallbackHits.push({ line: lineNo, detail: runFallbackHit });
        }
        const runSecrets = findSecretsInString(rest, '');
        if (runSecrets.length > 0) {
          for (const sec of runSecrets) ctx.recordSecret(sec);
          ctx.addFinding({
            ruleId: 'APA-505',
            scanner: 'ai-github-actions',
            defaultSeverity: 'CRITICAL',
            strictSeverity: 'CRITICAL',
            enforcement: ENFORCEMENT_STATIC,
            file: displayPath,
            line: lineNo,
            evidence: `Inline secret in workflow run command: ${scrubText(rest, runSecrets)}`,
            message: 'AI workflow contains a hardcoded secret instead of referencing GitHub Actions secrets.',
            remediation: 'Move credentials to GitHub Actions encrypted secrets (${{ secrets.* }}).',
            patchable: false,
          });
        }
      }
      continue;
    }

    // APA-505 & APA-506: Permissive with: / env: / action inputs
    const kvMatch = trimmed.match(/^([A-Za-z0-9_.-]+)\s*:\s*(.+)$/);
    if (kvMatch) {
      const k = kvMatch[1];
      const vRaw = kvMatch[2].replace(/\s+#.*$/, '').trim();
      const vUnquoted = vRaw.replace(/^["']|["']$/g, '');

      if (
        (/^(?:skip[_-]permissions|dangerously[_-]skip[_-]permissions)$/i.test(k) && vUnquoted.toLowerCase() === 'true') ||
        (/^(?:allowed[_-]tools|claude[_-]args)$/i.test(k) &&
          (/(?:^|[,\s])Bash(?:\(\*\))?(?:$|[,\s])/.test(vUnquoted) ||
            vUnquoted === '*' ||
            /--dangerously-skip-permissions\b/.test(vUnquoted)))
      ) {
        ctx.recordDeclared('ciGrants', { file: displayPath, kind: 'tool', value: `${k}: ${vUnquoted}` });
        ctx.addFinding({
          ruleId: 'APA-505',
          scanner: 'ai-github-actions',
          defaultSeverity: 'HIGH',
          strictSeverity: 'CRITICAL',
          enforcement: ENFORCEMENT_RUNTIME,
          file: displayPath,
          line: lineNo,
          evidence: `Permissive CI agent input: ${k}: ${vUnquoted}`,
          message: 'AI workflow configures unrestricted agent tool access or skips permission prompts.',
          remediation: 'Scope allowed_tools to specific read-only or test commands and disable skip-permissions.',
          patchable: false,
        });
      }

      // APA-506 inputs: explicit fallback/downgrade settings in with: / env:
      if (FALLBACK_BOOL_KEYS_RE.test(k) && isTruthyFallbackBool(vUnquoted)) {
        workflowFallbackHits.push({ line: lineNo, detail: `${k}: ${vUnquoted}` });
      } else if (FALLBACK_VALUE_KEYS_RE.test(k) && isEnabledFallbackValue(vUnquoted)) {
        workflowFallbackHits.push({ line: lineNo, detail: `${k}: ${vUnquoted}` });
      } else if (/^anthropic[_-]beta$/i.test(k) && /fallback/i.test(vUnquoted)) {
        workflowFallbackHits.push({ line: lineNo, detail: `${k}: ${vUnquoted}` });
      } else if (/^(?:claude[_-]args|args|extra[_-]args|flags)$/i.test(k)) {
        const argFb = detectWorkflowFallbackInText(vUnquoted);
        if (argFb) {
          workflowFallbackHits.push({ line: lineNo, detail: `${k}: ${argFb}` });
        }
      }

      // Check inline hardcoded secrets in workflow env:/with: key-values (AT-06)
      const secrets = findSecretsInString(vUnquoted, k);
      if (secrets.length > 0) {
        for (const sec of secrets) ctx.recordSecret(sec);
        ctx.addFinding({
          ruleId: 'APA-505',
          scanner: 'ai-github-actions',
          defaultSeverity: 'CRITICAL',
          strictSeverity: 'CRITICAL',
          enforcement: ENFORCEMENT_STATIC,
          file: displayPath,
          line: lineNo,
          evidence: `Inline secret in workflow ${k}: ${scrubText(vUnquoted, secrets)}`,
          message: 'AI workflow contains a hardcoded secret or token instead of ${{ secrets.* }}.',
          remediation: 'Replace inline secrets with GitHub Actions encrypted secrets (${{ secrets.* }}).',
          patchable: false,
        });
      }
    }
  }

  if (inPermBlock) {
    flushPermissions();
  }

  // APA-506: Claude frontier-model / untrusted-PR workflow fallback-downgrade & refusal/retention hygiene
  const hasFrontierClaude = FRONTIER_CLAUDE_MODEL_RE.test(content);
  const hasClaudeStep = CLAUDE_WORKFLOW_RE.test(content);
  if (workflowFallbackHits.length > 0 && (hasFrontierClaude || (hasClaudeStep && hasUntrustedTrigger))) {
    const hasRefusalHandling = /\bstop_reason\b[^\n]*refusal|\brefusal\b[^\n]*stop_reason/i.test(content);
    const hasZdrVerified = /\b(?:zero[-_\s]?data[-_\s]?retention|zdr)\b/i.test(content);
    const refusalNote = hasRefusalHandling
      ? ''
      : ' No explicit stop_reason: "refusal" handling detected.';
    const retentionNote = hasZdrVerified
      ? ''
      : ' Standard API retention is up to 30 days unless Zero Data Retention (ZDR) is verified.';
    for (const hit of workflowFallbackHits) {
      ctx.addFinding({
        ruleId: 'APA-506',
        scanner: 'ai-github-actions',
        defaultSeverity: 'MEDIUM',
        strictSeverity: 'HIGH',
        enforcement: ENFORCEMENT_STATIC,
        file: displayPath,
        line: hit.line,
        evidence: `Claude workflow enables model fallback (${hit.detail})`,
        message:
          'Claude workflow enables automatic model fallback on untrusted PR/issue or frontier-model inputs, allowing prompt-injection downgrade to older models.' +
          refusalNote +
          retentionNote,
        remediation:
          'Remove --allow-fallback / fallback_model / fallback beta headers, handle stop_reason: "refusal" explicitly, and verify Zero Data Retention (ZDR) for sensitive repository data.',
        patchable: false,
      });
    }
  }
}

function runAiGithubActionsScanner(ctx, realRoot) {
  const workflows = walkSubdir(
    ctx,
    realRoot,
    path.join(realRoot, '.github', 'workflows'),
    '.github/workflows',
    (name) => name.endsWith('.yml') || name.endsWith('.yaml'),
    2,
  );

  for (const item of workflows) {
    // Check containment and size before reading, then filter to AI workflows
    const check = checkSymlinkContainment(realRoot, item.absPath);
    if (!check.exists) continue;
    if (check.escaped) {
      ctx.addFinding({
        ruleId: 'APA-002',
        scanner: 'scanner-diagnostics',
        defaultSeverity: 'INFO',
        strictSeverity: 'MEDIUM',
        enforcement: ENFORCEMENT_STATIC,
        file: item.displayPath,
        line: 1,
        evidence: 'Symlink target resolves outside containment root',
        message: 'Skipped symlink pointing outside the allowed scan root.',
        remediation: 'Replace external symlinks with in-repo workflow files.',
        patchable: false,
      });
      continue;
    }
    if (!check.isFile || check.size > MAX_FILE_BYTES) continue;

    let rawBuf;
    try {
      rawBuf = fs.readFileSync(check.realPath);
    } catch {
      continue;
    }
    const content = rawBuf.toString('utf8');
    // Skip non-AI workflows intentionally to keep false-positive noise low (PRD 4.3 Scanner 5)
    if (!AI_WORKFLOW_RE.test(content)) continue;

    ctx.hasAnyAiConfig = true;
    const hash = sha256Hex(rawBuf);
    ctx.recordFileScanned(item.displayPath, 'ai-github-actions', hash);
    scanAiWorkflowFile(ctx, { content, sha256: hash, displayPath: item.displayPath });
  }
}

// ============================================================================
// Scanner 6: Verifier Self-Edit Exposure (verifier-self-edit) - APA-601..604
// ============================================================================

function isStubVerifierCmd(content) {
  const lines = content
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== '' && !l.startsWith('#') && !/^rem\b/i.test(l));

  if (lines.length === 0) return true;

  for (const line of lines) {
    // Split chained shell commands (&&, ||, ;)
    const parts = line
      .split(/&&|\|\||;/)
      .map((p) => p.trim())
      .filter(Boolean);
    for (const part of parts) {
      const isNoOp =
        part === 'true' ||
        part === ':' ||
        /^exit\s*0?$/.test(part) ||
        /^echo\b/.test(part) ||
        /^printf\b/.test(part) ||
        /^noop$/i.test(part) ||
        part.includes('VERIFY_CMD_UNCONFIGURED');
      if (!isNoOp) {
        return false;
      }
    }
  }
  return true;
}

function collectHookCommands(hooksObj) {
  const cmds = [];
  if (!hooksObj || typeof hooksObj !== 'object') return cmds;

  function visit(node) {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node) visit(item);
      return;
    }
    if (typeof node.command === 'string') {
      cmds.push(node.command);
    }
    for (const val of Object.values(node)) {
      if (val && typeof val === 'object') visit(val);
    }
  }
  visit(hooksObj);
  return cmds;
}

const RELATIVE_HOOK_PATH_RE =
  /(?:^|\s)(?:\.\.?\/|\.(?:harness|claude|scripts)\/|(?:scripts|hooks|tools|bin)\/)[^\s"']+/;

function runVerifierSelfEditScanner(ctx, realRoot) {
  const verifyCmd = safeReadFile(
    ctx,
    realRoot,
    path.join(realRoot, '.harness', 'verify.cmd'),
    '.harness/verify.cmd',
    'verifier-self-edit',
  );
  const verifyLoop = safeReadFile(
    ctx,
    realRoot,
    path.join(realRoot, '.harness', 'verify-loop.mjs'),
    '.harness/verify-loop.mjs',
    'verifier-self-edit',
  );

  if (verifyCmd || verifyLoop) {
    ctx.hasAnyAiConfig = true;
    ctx.repoHasHarnessVerifier = true;
  }

  // APA-602: No-op or stub verifier in .harness/verify.cmd
  if (verifyCmd && isStubVerifierCmd(verifyCmd.content)) {
    ctx.addFinding({
      ruleId: 'APA-602',
      scanner: 'verifier-self-edit',
      defaultSeverity: 'HIGH',
      strictSeverity: 'CRITICAL',
      enforcement: ENFORCEMENT_STATIC,
      file: '.harness/verify.cmd',
      line: 1,
      evidence: `Verifier command is empty or no-op stub: ${verifyCmd.content.trim().slice(0, 80) || '(empty)'}`,
      message: '.harness/verify.cmd executes a no-op or stub command instead of real verification checks.',
      remediation: 'Configure .harness/verify.cmd with a real test or build verification command (for example node --test).',
      patchable: false,
    });
  }

  // APA-601: Missing self-edit deny rules when .harness/verify.cmd or .claude/settings.json is present
  if (verifyCmd || verifyLoop || ctx.repoClaudeSettingsExists) {
    const missingVerifier = computeMissingVerifierDenies(ctx.repoClaudeDenySet);
    ctx.repoMissingVerifierDenies = missingVerifier;
    if (missingVerifier.length > 0) {
      const targetFile = ctx.repoClaudeSettingsExists ? '.claude/settings.json' : '.harness/verify.cmd';
      const line = ctx.repoClaudeSettingsRaw ? findLineNumber(ctx.repoClaudeSettingsRaw, '"deny"') : 1;
      ctx.addFinding({
        ruleId: 'APA-601',
        scanner: 'verifier-self-edit',
        defaultSeverity: 'MEDIUM',
        strictSeverity: 'HIGH',
        enforcement: ENFORCEMENT_STATIC,
        file: targetFile,
        line,
        evidence: `permissions.deny missing verifier self-edit denies: ${missingVerifier.join(', ')}`,
        message: 'Agent is not statically denied from editing verifier scripts or .claude/settings.json.',
        remediation: `Add ${missingVerifier.join(', ')} to .claude/settings.json permissions.deny (review --patch output).`,
        patchable: true,
      });
    }
  }

  // APA-603: Relative hook script path missing ${CLAUDE_PROJECT_DIR} or ${CLAUDE_PLUGIN_ROOT}
  if (ctx.repoClaudeSettingsParsed && ctx.repoClaudeSettingsParsed.hooks) {
    const cmds = collectHookCommands(ctx.repoClaudeSettingsParsed.hooks);
    for (const cmd of cmds) {
      const hasRootVar =
        cmd.includes('${CLAUDE_PROJECT_DIR}') ||
        cmd.includes('$CLAUDE_PROJECT_DIR') ||
        cmd.includes('${CLAUDE_PLUGIN_ROOT}') ||
        cmd.includes('$CLAUDE_PLUGIN_ROOT');
      if (!hasRootVar && RELATIVE_HOOK_PATH_RE.test(cmd)) {
        ctx.addFinding({
          ruleId: 'APA-603',
          scanner: 'verifier-self-edit',
          defaultSeverity: 'MEDIUM',
          strictSeverity: 'HIGH',
          enforcement: ENFORCEMENT_STATIC,
          file: '.claude/settings.json',
          line: findLineNumber(ctx.repoClaudeSettingsRaw || '', cmd),
          evidence: `Relative hook command missing root variable: ${cmd}`,
          message: 'Hook command uses a relative script path without ${CLAUDE_PROJECT_DIR} or ${CLAUDE_PLUGIN_ROOT}.',
          remediation: 'Prefix relative hook script paths with "${CLAUDE_PROJECT_DIR}/..." so subfolder runs resolve reliably.',
          patchable: false,
        });
      }
    }
  }

  // APA-604: Repo has AI agent configs but lacks .claude/settings.json baseline deny rules
  if (ctx.hasAnyAiConfig && !ctx.repoClaudeSettingsExists) {
    ctx.repoMissingSecretDenies = [...REQUIRED_SECRET_DENIES];
    ctx.repoMissingDestructiveDenies = [...REQUIRED_DESTRUCTIVE_DENIES];
    ctx.repoMissingVerifierDenies = [...REQUIRED_VERIFIER_DENIES];
    ctx.addFinding({
      ruleId: 'APA-604',
      scanner: 'verifier-self-edit',
      defaultSeverity: 'INFO',
      strictSeverity: 'MEDIUM',
      enforcement: ENFORCEMENT_RUNTIME,
      file: '.claude/settings.json',
      line: 1,
      evidence: 'AI agent configs present without repo .claude/settings.json baseline deny rules',
      message: 'Repository uses AI coding agent configs but lacks a .claude/settings.json baseline deny file.',
      remediation: 'Add a repo .claude/settings.json with secret, destructive-command, and verifier self-edit denies (review --patch output).',
      patchable: true,
    });
  }
}

// ============================================================================
// Scanner 7: .gitignore Secret & Local-Config Gaps (gitignore-gaps) - APA-701..704
// ============================================================================

function parseGitignorePatterns(content) {
  return content
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== '' && !l.startsWith('#') && !l.startsWith('!'));
}

function normalizeIgnoreEntry(p) {
  return p.replace(/^\/+/, '').replace(/^\*\*\//, '');
}

function gitignoreCovers(patterns, target) {
  const normSet = new Set(patterns.map(normalizeIgnoreEntry));
  if (normSet.has(target)) return true;

  if (target === '.env') {
    return normSet.has('.env*') || normSet.has('.env');
  }
  if (target === '.env.*') {
    return normSet.has('.env*') || normSet.has('.env.*');
  }
  if (target === '*.pem') {
    return normSet.has('*.pem') || normSet.has('**/*.pem');
  }
  if (target === '*.key') {
    return normSet.has('*.key') || normSet.has('**/*.key');
  }
  if (target === '.claude/settings.local.json') {
    return (
      normSet.has('.claude/settings.local.json') ||
      normSet.has('.claude/*.local.json') ||
      normSet.has('*.local.json') ||
      normSet.has('settings.local.json')
    );
  }
  if (target === '.harness/operator.local.json') {
    return (
      normSet.has('.harness/operator.local.json') ||
      normSet.has('.harness/*.local.json') ||
      normSet.has('*.local.json') ||
      normSet.has('operator.local.json')
    );
  }
  if (target === '.harness/loop-state.*.json') {
    return (
      normSet.has('.harness/loop-state.*.json') ||
      normSet.has('.harness/loop-state*.json') ||
      normSet.has('loop-state.*.json')
    );
  }
  if (target === '.mcp.local.json') {
    return normSet.has('.mcp.local.json') || normSet.has('*.local.json');
  }
  return false;
}

function isTrackedSensitivePath(relPosix) {
  const base = path.posix.basename(relPosix);
  if (base === '.env') return true;
  if (base.startsWith('.env.') && !isEnvExampleName(base)) return true;
  if (base.endsWith('.pem') || base.endsWith('.key')) return true;
  if (
    relPosix === '.claude/settings.local.json' ||
    relPosix === '.harness/operator.local.json' ||
    relPosix === '.mcp.local.json'
  ) {
    return true;
  }
  return false;
}

const MAX_GIT_INDEX_BYTES = 64 * 1024 * 1024;

function resolveGitDir(realRoot) {
  const dotGit = path.join(realRoot, '.git');
  let st;
  try {
    st = fs.lstatSync(dotGit);
  } catch {
    return null;
  }
  if (st.isDirectory()) return dotGit;
  if (st.isFile() && st.size <= 4096) {
    try {
      const txt = fs.readFileSync(dotGit, 'utf8').trim();
      const m = txt.match(/^gitdir:\s*(.+)$/i);
      if (m) {
        return path.resolve(realRoot, m[1].trim());
      }
    } catch {
      return null;
    }
  }
  return null;
}

export function readGitIndexPaths(realRoot) {
  const gitDir = resolveGitDir(realRoot);
  if (!gitDir) return [];
  const indexPath = path.join(gitDir, 'index');
  let st;
  try {
    st = fs.statSync(indexPath);
  } catch {
    return [];
  }
  if (!st.isFile() || st.size < 12 || st.size > MAX_GIT_INDEX_BYTES) return [];

  let buf;
  try {
    buf = fs.readFileSync(indexPath);
  } catch {
    return [];
  }
  if (buf.length < 12 || buf.toString('ascii', 0, 4) !== 'DIRC') return [];

  const version = buf.readUInt32BE(4);
  if (version < 2 || version > 4) return [];
  const numEntries = buf.readUInt32BE(8);

  let hashLen = 20;
  try {
    const cfgPath = path.join(gitDir, 'config');
    if (fs.existsSync(cfgPath) && fs.statSync(cfgPath).size <= 256 * 1024) {
      const cfgText = fs.readFileSync(cfgPath, 'utf8');
      if (/\bobjectformat\s*=\s*sha256\b/i.test(cfgText)) {
        hashLen = 32;
      }
    }
  } catch {
    // Default to 20-byte SHA-1 object IDs
  }

  const paths = new Set();
  let offset = 12;
  let prevPath = '';

  for (let i = 0; i < numEntries; i++) {
    const entryStart = offset;
    const fixedLen = 40 + hashLen + 2;
    if (offset + fixedLen > buf.length) break;

    const flags = buf.readUInt16BE(offset + 40 + hashLen);
    offset += fixedLen;

    if (version >= 3 && (flags & 0x4000) !== 0) {
      if (offset + 2 > buf.length) break;
      offset += 2;
    }

    let entryPath = '';
    if (version === 4) {
      if (offset >= buf.length) break;
      let c = buf[offset++];
      let stripLen = c & 0x7f;
      while ((c & 0x80) !== 0) {
        if (offset >= buf.length) break;
        c = buf[offset++];
        stripLen = ((stripLen + 1) << 7) | (c & 0x7f);
      }
      const nulIdx = buf.indexOf(0, offset);
      if (nulIdx === -1) break;
      const suffix = buf.toString('utf8', offset, nulIdx);
      const keepLen = Math.max(0, prevPath.length - stripLen);
      entryPath = prevPath.slice(0, keepLen) + suffix;
      prevPath = entryPath;
      offset = nulIdx + 1;
    } else {
      const nameLen = flags & 0x0fff;
      let nulIdx = -1;
      if (nameLen < 0x0fff && offset + nameLen < buf.length && buf[offset + nameLen] === 0) {
        nulIdx = offset + nameLen;
      } else {
        nulIdx = buf.indexOf(0, offset);
      }
      if (nulIdx === -1) break;
      entryPath = buf.toString('utf8', offset, nulIdx);
      offset = nulIdx + 1;
      while ((offset - entryStart) % 8 !== 0) {
        offset++;
      }
    }

    if (entryPath) {
      paths.add(entryPath.replace(/\\/g, '/'));
    }
  }

  return [...paths].sort();
}

function runGitignoreGapsScanner(ctx, realRoot) {
  const hasGitDir = fs.existsSync(path.join(realRoot, '.git'));
  const giFile = safeReadFile(
    ctx,
    realRoot,
    path.join(realRoot, '.gitignore'),
    '.gitignore',
    'gitignore-gaps',
  );

  if (giFile) {
    ctx.repoGitignoreExists = true;
    ctx.repoGitignoreRaw = giFile.content;
  }

  // Only enforce .gitignore gaps if .gitignore exists OR repo has .git OR AI configs exist
  if (giFile || hasGitDir || ctx.hasAnyAiConfig) {
    const patterns = giFile ? parseGitignorePatterns(giFile.content) : [];

    // APA-701: .env / .env.*
    const missingEnv = REQUIRED_GITIGNORE_ENV.filter((p) => !gitignoreCovers(patterns, p));
    ctx.repoMissingGitignoreEnv = missingEnv;
    if (missingEnv.length > 0) {
      ctx.addFinding({
        ruleId: 'APA-701',
        scanner: 'gitignore-gaps',
        defaultSeverity: 'HIGH',
        strictSeverity: 'CRITICAL',
        enforcement: ENFORCEMENT_STATIC,
        file: '.gitignore',
        line: 1,
        evidence: `.gitignore missing ${missingEnv.join(', ')}`,
        message: '.gitignore does not ignore .env / .env.* secret files.',
        remediation: `Add ${missingEnv.join(', ')} to .gitignore (review --patch output).`,
        patchable: true,
      });
    }

    // APA-702: *.pem, *.key
    const missingKeys = REQUIRED_GITIGNORE_KEYS.filter((p) => !gitignoreCovers(patterns, p));
    ctx.repoMissingGitignoreKeys = missingKeys;
    if (missingKeys.length > 0) {
      ctx.addFinding({
        ruleId: 'APA-702',
        scanner: 'gitignore-gaps',
        defaultSeverity: 'MEDIUM',
        strictSeverity: 'HIGH',
        enforcement: ENFORCEMENT_STATIC,
        file: '.gitignore',
        line: 1,
        evidence: `.gitignore missing ${missingKeys.join(', ')}`,
        message: '.gitignore does not ignore private key files (*.pem, *.key).',
        remediation: `Add ${missingKeys.join(', ')} to .gitignore (review --patch output).`,
        patchable: true,
      });
    }

    // APA-703: local AI/harness state ignores
    const missingLocal = REQUIRED_GITIGNORE_LOCAL.filter((p) => !gitignoreCovers(patterns, p));
    ctx.repoMissingGitignoreLocal = missingLocal;
    if (missingLocal.length > 0) {
      ctx.addFinding({
        ruleId: 'APA-703',
        scanner: 'gitignore-gaps',
        defaultSeverity: 'MEDIUM',
        strictSeverity: 'HIGH',
        enforcement: ENFORCEMENT_STATIC,
        file: '.gitignore',
        line: 1,
        evidence: `.gitignore missing ${missingLocal.join(', ')}`,
        message: '.gitignore does not ignore local AI agent and harness state override files.',
        remediation: `Add ${missingLocal.join(', ')} to .gitignore (review --patch output).`,
        patchable: true,
      });
    }
  }

  // APA-704: Strictly read-only pure-fs git index check (zero subprocesses; never reads .env* contents)
  if (hasGitDir) {
    try {
      const tracked = readGitIndexPaths(realRoot);
      for (const posixRel of tracked) {
        if (isTrackedSensitivePath(posixRel)) {
          ctx.addFinding({
            ruleId: 'APA-704',
            scanner: 'gitignore-gaps',
            defaultSeverity: 'CRITICAL',
            strictSeverity: 'CRITICAL',
            enforcement: ENFORCEMENT_STATIC,
            file: posixRel,
            line: 1,
            evidence: `Sensitive or local-override file is tracked in git index: ${posixRel}`,
            message: 'Secret file or local agent override is tracked in git.',
            remediation: `Remove ${posixRel} from git tracking (git rm --cached) and rotate any exposed credentials.`,
            patchable: false,
          });
        }
      }
    } catch {
      // Unreadable or non-standard git index: skip cleanly without failing
    }
  }
}

// ============================================================================
// Canonical JSON & Deterministic postureHash
// ============================================================================

export function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalStringify(item)).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalStringify(value[k])).join(',') + '}';
}

function computeSummary(findings, failOn) {
  const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, INFO: 0 };
  const byEnforcement = {
    [ENFORCEMENT_STATIC]: 0,
    [ENFORCEMENT_RUNTIME]: 0,
  };
  for (const f of findings) {
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
    byEnforcement[f.enforcement] = (byEnforcement[f.enforcement] || 0) + 1;
  }

  const thresholdRank = FAIL_ON_LEVELS[failOn] ?? FAIL_ON_LEVELS.high;
  const hasFailing = findings.some((f) => SEVERITY_RANK[f.severity] <= thresholdRank);

  return {
    totalFindings: findings.length,
    bySeverity,
    byEnforcement,
    exitCode: hasFailing ? 1 : 0,
  };
}

function buildPostureReport(ctx, durationMs) {
  const filesScanned = ctx.getFilesScanned();
  const findings = ctx.getSortedFindings();
  const summary = computeSummary(findings, ctx.failOn);
  const profile = ctx.strict ? 'strict' : 'default';
  const scanScope = {
    mode: ctx.includeUserHome ? 'repo+user-home' : 'repo-only',
    includeUserHome: Boolean(ctx.includeUserHome),
  };

  const hashCore = {
    schema: SCHEMA_ID,
    profile,
    scanScope,
    filesScanned,
    summary,
    findings,
  };
  const postureHash = sha256Hex(canonicalStringify(hashCore));

  return {
    schema: SCHEMA_ID,
    schemaVersion: SCHEMA_VERSION,
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    profile,
    scanScope,
    generatedAt: new Date().toISOString(),
    durationMs,
    filesScanned,
    summary,
    findings,
    postureHash,
    disclaimer: DISCLAIMER,
  };
}

// ============================================================================
// Missing Evidence / UNKNOWN Layers & Cross-Revision Permission Diff
// ============================================================================

export function buildUnknownLayers(includeUserHome) {
  const layers = [
    {
      layer: 'managed-enterprise-policy',
      status: 'UNKNOWN',
      reason: 'Enterprise or MDM-enforced managed policies outside the repository cannot be verified from a static checkout.',
    },
  ];
  if (!includeUserHome) {
    layers.push({
      layer: 'user-home-settings',
      status: 'UNKNOWN',
      reason: 'User-level configs (~/.claude/settings.json, ~/.claude.json, ~/.cursor/mcp.json, ~/.codex/config.toml) were not audited because --include-user-home is off.',
    });
  } else {
    layers.push({
      layer: 'other-user-home-environments',
      status: 'UNKNOWN',
      reason: 'Only the active user home was audited; other developer machines and CI runner homes remain unobserved.',
    });
  }
  layers.push(
    {
      layer: 'cli-runtime-flags',
      status: 'UNKNOWN',
      reason: 'Invocation-time CLI flags (for example --dangerously-skip-permissions, --allowedTools, or --mcp-config) are not recorded in static repository files.',
    },
    {
      layer: 'mcp-server-runtime-grants',
      status: 'UNKNOWN',
      reason: 'Dynamic MCP tool schemas, OAuth tokens, and server-side filesystem or network permissions are unobserved statically.',
    },
    {
      layer: 'host-os-sandbox-and-network',
      status: 'UNKNOWN',
      reason: 'OS sandboxing, container isolation, and outbound proxy/firewall enforcement depend on the runtime host.',
    },
  );
  return layers;
}

function findingDiffKey(f) {
  return `${f.ruleId}|${f.file}|${f.severity}|${f.evidence}`;
}

export function computePermissionDiff(baseResult, targetResult, includeUserHome = false) {
  const declaredChanges = [];

  // 1. Permission rules (Claude settings allow/deny/bypass)
  const baseRules = new Map(
    baseResult.ctx.declared.permissionRules.map((r) => [`${r.file}|${r.kind}|${r.rule}`, r]),
  );
  const targetRules = new Map(
    targetResult.ctx.declared.permissionRules.map((r) => [`${r.file}|${r.kind}|${r.rule}`, r]),
  );

  for (const [k, r] of targetRules.entries()) {
    if (!baseRules.has(k)) {
      if (r.kind === 'allow') {
        declaredChanges.push({
          change: 'ADDED',
          category: 'permission-rule',
          direction: 'EXPANSION',
          file: r.file,
          detail: `permissions.allow += ${r.rule}`,
          consequence:
            'Widens permitted agent actions; stale or broad allow rules may bypass Claude Code auto-mode safety checks.',
        });
      } else if (r.kind === 'bypass') {
        declaredChanges.push({
          change: 'ADDED',
          category: 'permission-rule',
          direction: 'EXPANSION',
          file: r.file,
          detail: `permission bypass enabled: ${r.rule}`,
          consequence:
            'Disables interactive confirmation walls across the agent session under static settings.',
        });
      } else {
        declaredChanges.push({
          change: 'ADDED',
          category: 'permission-rule',
          direction: 'RESTRICTION',
          file: r.file,
          detail: `permissions.deny += ${r.rule}`,
          consequence: 'Adds a static deny rule restricting agent file or command access.',
        });
      }
    }
  }

  for (const [k, r] of baseRules.entries()) {
    if (!targetRules.has(k)) {
      if (r.kind === 'deny') {
        declaredChanges.push({
          change: 'REMOVED',
          category: 'permission-rule',
          direction: 'EXPANSION',
          file: r.file,
          detail: `permissions.deny -= ${r.rule}`,
          consequence:
            'Removes a static deny wall, expanding what the agent can read, modify, or execute.',
        });
      } else if (r.kind === 'allow') {
        declaredChanges.push({
          change: 'REMOVED',
          category: 'permission-rule',
          direction: 'RESTRICTION',
          file: r.file,
          detail: `permissions.allow -= ${r.rule}`,
          consequence: 'Removes a previously permitted allow rule, tightening static agent scope.',
        });
      } else {
        declaredChanges.push({
          change: 'REMOVED',
          category: 'permission-rule',
          direction: 'RESTRICTION',
          file: r.file,
          detail: `permission bypass removed: ${r.rule}`,
          consequence: 'Restores interactive confirmation walls previously bypassed in static settings.',
        });
      }
    }
  }

  // 2. MCP servers
  const mcpKey = (m) => `${m.file}|${m.name}|${m.transport}|${m.target}|${m.elevatedFlags.join(',')}`;
  const baseMcp = new Map(baseResult.ctx.declared.mcpServers.map((m) => [mcpKey(m), m]));
  const targetMcp = new Map(targetResult.ctx.declared.mcpServers.map((m) => [mcpKey(m), m]));

  for (const [k, m] of targetMcp.entries()) {
    if (!baseMcp.has(k)) {
      const flagNote = m.elevatedFlags.length > 0 ? ` [flags: ${m.elevatedFlags.join(', ')}]` : '';
      declaredChanges.push({
        change: 'ADDED',
        category: 'mcp-server',
        direction: 'EXPANSION',
        file: m.file,
        detail: `MCP server "${m.name}" (${m.transport}: ${m.target})${flagNote}`,
        consequence:
          'Exposes a new or altered MCP tool surface; exact callable tools depend on runtime MCP server grants.',
      });
    }
  }
  for (const [k, m] of baseMcp.entries()) {
    if (!targetMcp.has(k)) {
      declaredChanges.push({
        change: 'REMOVED',
        category: 'mcp-server',
        direction: 'RESTRICTION',
        file: m.file,
        detail: `MCP server "${m.name}" (${m.transport}: ${m.target})`,
        consequence: 'Removes an MCP server configuration from the agent surface.',
      });
    }
  }

  // 3. AI GitHub Actions CI grants
  const ciKey = (c) => `${c.file}|${c.kind}|${c.value}`;
  const baseCi = new Map(baseResult.ctx.declared.ciGrants.map((c) => [ciKey(c), c]));
  const targetCi = new Map(targetResult.ctx.declared.ciGrants.map((c) => [ciKey(c), c]));

  for (const [k, c] of targetCi.entries()) {
    if (!baseCi.has(k)) {
      declaredChanges.push({
        change: 'ADDED',
        category: 'ci-grant',
        direction: 'EXPANSION',
        file: c.file,
        detail: `CI ${c.kind}: ${c.value}`,
        consequence: 'Widens AI GitHub Actions workflow trigger privileges, token write scopes, or autonomous tool grants.',
      });
    }
  }
  for (const [k, c] of baseCi.entries()) {
    if (!targetCi.has(k)) {
      declaredChanges.push({
        change: 'REMOVED',
        category: 'ci-grant',
        direction: 'RESTRICTION',
        file: c.file,
        detail: `CI ${c.kind}: ${c.value}`,
        consequence: 'Tightens AI GitHub Actions workflow triggers, write scopes, or autonomous tool grants.',
      });
    }
  }

  // 4. Codex policies
  const codexKey = (p) => `${p.file}|${p.key}|${p.value}`;
  const baseCodex = new Map(baseResult.ctx.declared.codexPolicies.map((p) => [codexKey(p), p]));
  const targetCodex = new Map(targetResult.ctx.declared.codexPolicies.map((p) => [codexKey(p), p]));

  for (const [k, p] of targetCodex.entries()) {
    if (!baseCodex.has(k) && p.widening) {
      declaredChanges.push({
        change: 'ADDED',
        category: 'codex-policy',
        direction: 'EXPANSION',
        file: p.file,
        detail: `${p.key} = ${p.value}`,
        consequence: 'Widens Codex execution, approval, outbound network, or writable filesystem boundaries.',
      });
    }
  }
  for (const [k, p] of baseCodex.entries()) {
    if (!targetCodex.has(k) && p.widening) {
      declaredChanges.push({
        change: 'REMOVED',
        category: 'codex-policy',
        direction: 'RESTRICTION',
        file: p.file,
        detail: `${p.key} = ${p.value}`,
        consequence: 'Removes a permissive Codex sandbox, approval, network, or external write setting.',
      });
    }
  }

  // 5. Risk findings delta (line-number-insensitive so neutral comment shifts report 0 expansions)
  const baseFindings = new Map(baseResult.report.findings.map((f) => [findingDiffKey(f), f]));
  const targetFindings = new Map(targetResult.report.findings.map((f) => [findingDiffKey(f), f]));
  let addedFindings = 0;
  let removedFindings = 0;

  for (const [k, f] of targetFindings.entries()) {
    if (!baseFindings.has(k)) {
      addedFindings++;
      declaredChanges.push({
        change: 'ADDED',
        category: 'finding',
        direction: 'EXPANSION',
        ruleId: f.ruleId,
        severity: f.severity,
        file: f.file,
        detail: `[${f.severity}] [${f.ruleId}] ${f.evidence}`,
        consequence: f.message,
      });
    }
  }
  for (const [k, f] of baseFindings.entries()) {
    if (!targetFindings.has(k)) {
      removedFindings++;
      declaredChanges.push({
        change: 'REMOVED',
        category: 'finding',
        direction: 'RESTRICTION',
        ruleId: f.ruleId,
        severity: f.severity,
        file: f.file,
        detail: `[${f.severity}] [${f.ruleId}] ${f.evidence}`,
        consequence: `Previously flagged finding resolved: ${f.message}`,
      });
    }
  }

  const directionRank = { EXPANSION: 0, RESTRICTION: 1, NEUTRAL: 2 };
  declaredChanges.sort((a, b) => {
    const dr = (directionRank[a.direction] ?? 2) - (directionRank[b.direction] ?? 2);
    if (dr !== 0) return dr;
    if (a.change !== b.change) return a.change < b.change ? -1 : 1;
    if (a.category !== b.category) return a.category < b.category ? -1 : 1;
    if (a.file !== b.file) return a.file < b.file ? -1 : 1;
    return a.detail < b.detail ? -1 : a.detail > b.detail ? 1 : 0;
  });

  const added = declaredChanges.filter((c) => c.change === 'ADDED');
  const removed = declaredChanges.filter((c) => c.change === 'REMOVED');
  const expansions = declaredChanges.filter((c) => c.direction === 'EXPANSION');
  const restrictions = declaredChanges.filter((c) => c.direction === 'RESTRICTION');

  const assumptions = [
    'Comparison evaluates declared static repository configuration files between baseDir and targetDir only.',
    'Higher-priority enterprise/managed policies, unobserved user-home settings, CLI flags, and runtime sandboxes can override or expand effective permissions.',
    'Broad or stale permissions.allow entries are assumed to bypass interactive prompts and Claude Code auto-mode safety checks for matching invocations.',
  ];

  return {
    summary: {
      basePostureHash: baseResult.report.postureHash,
      targetPostureHash: targetResult.report.postureHash,
      postureChanged: baseResult.report.postureHash !== targetResult.report.postureHash,
      totalChanges: declaredChanges.length,
      added: added.length,
      removed: removed.length,
      expansions: expansions.length,
      restrictions: restrictions.length,
      addedFindings,
      removedFindings,
    },
    declaredChanges,
    added,
    removed,
    expansions,
    restrictions,
    assumptions,
    unknownLayers: buildUnknownLayers(includeUserHome),
  };
}

// ============================================================================
// Markdown Risk Report Renderer
// ============================================================================

function renderMarkdownReport(report, displayOpts = {}) {
  const showAll = Boolean(displayOpts.all);
  const maxFindings = showAll
    ? report.findings.length
    : Number.isInteger(displayOpts.maxFindings) && displayOpts.maxFindings >= 1
      ? displayOpts.maxFindings
      : DEFAULT_MAX_FINDINGS;

  const lines = [];
  lines.push('# Agent Permission Posture Report');
  lines.push('');
  lines.push(`- **Tool:** \`${report.tool.name}@${report.tool.version}\``);
  lines.push(`- **Profile:** \`${report.profile}\``);
  lines.push(`- **Scan Scope:** \`${report.scanScope.mode}\` (\`includeUserHome: ${report.scanScope.includeUserHome}\`)`);
  lines.push(`- **Files Scanned:** ${report.filesScanned.length}`);
  lines.push(`- **Total Findings:** ${report.summary.totalFindings}`);
  lines.push(`- **Posture Hash (SHA-256):** \`${report.postureHash}\``);
  lines.push(`- **Duration:** ${report.durationMs}ms`);
  lines.push('');
  lines.push('## Summary');
  lines.push('');
  lines.push('| Severity | Count |');
  lines.push('| :--- | ---: |');
  lines.push(`| CRITICAL | ${report.summary.bySeverity.CRITICAL} |`);
  lines.push(`| HIGH | ${report.summary.bySeverity.HIGH} |`);
  lines.push(`| MEDIUM | ${report.summary.bySeverity.MEDIUM} |`);
  lines.push(`| INFO | ${report.summary.bySeverity.INFO} |`);
  lines.push('');
  lines.push(
    `Enforcement Layers: \`[${ENFORCEMENT_STATIC}]\` = ${report.summary.byEnforcement[ENFORCEMENT_STATIC]} | \`[${ENFORCEMENT_RUNTIME}]\` = ${report.summary.byEnforcement[ENFORCEMENT_RUNTIME]}`,
  );
  lines.push('');

  if (report.diff) {
    const d = report.diff;
    lines.push('## Cross-Revision Permission Diff');
    lines.push('');
    lines.push(`- **Base Posture Hash:** \`${d.summary.basePostureHash}\``);
    lines.push(`- **Target Posture Hash:** \`${d.summary.targetPostureHash}\``);
    lines.push(
      `- **Capability Delta:** ${d.summary.expansions} expansion(s), ${d.summary.restrictions} restriction(s) (${d.summary.added} ADDED, ${d.summary.removed} REMOVED)`,
    );
    lines.push('');

    lines.push('### 1. Declared Change');
    lines.push('');
    if (d.declaredChanges.length === 0) {
      lines.push('No declared permission, MCP, CI, Codex, or risk-finding changes detected (0 expansions).');
    } else {
      lines.push('| Change | Direction | Category | File | Detail |');
      lines.push('| :--- | :--- | :--- | :--- | :--- |');
      for (const item of d.declaredChanges) {
        const safeDetail = item.detail.replace(/\|/g, '\\|');
        lines.push(`| ${item.change} | ${item.direction} | ${item.category} | \`${item.file}\` | ${safeDetail} |`);
      }
    }
    lines.push('');

    lines.push('### 2. Consequence (Under Stated Assumptions)');
    lines.push('');
    for (const a of d.assumptions) {
      lines.push(`- *Assumption:* ${a}`);
    }
    lines.push('');
    if (d.expansions.length === 0 && d.restrictions.length === 0) {
      lines.push('- **Net Effect:** Zero new agent capabilities or static risk expansions introduced by this revision.');
    } else {
      for (const item of d.declaredChanges) {
        lines.push(`- **[${item.change} / ${item.direction}]** \`${item.file}\`: ${item.consequence}`);
      }
    }
    lines.push('');

    lines.push('### 3. Missing Evidence / UNKNOWN Layers');
    lines.push('');
    for (const layer of d.unknownLayers) {
      lines.push(`- **[${layer.status}]** \`${layer.layer}\`: ${layer.reason}`);
    }
    lines.push('');
  }

  if (report.findings.length === 0) {
    lines.push('## Findings');
    lines.push('');
    lines.push('No static permission posture findings detected under the active profile.');
    lines.push('');
  } else {
    const displayed = report.findings.slice(0, maxFindings);
    const truncated = report.findings.length > displayed.length;
    lines.push('## Prioritized Findings');
    lines.push('');
    if (truncated) {
      lines.push(
        `Showing top ${displayed.length} of ${report.findings.length} findings; pass --all for full list`,
      );
      lines.push('');
    }
    for (const f of displayed) {
      const patchTag = f.patchable ? ' *(patchable via --patch)*' : '';
      lines.push(`- **[${f.severity}] [${f.ruleId}] [${f.enforcement}]** \`${f.file}:${f.line}\`${patchTag}`);
      lines.push(`  - **Message:** ${f.message}`);
      lines.push(`  - **Evidence:** ${f.evidence}`);
      lines.push(`  - **Remediation:** ${f.remediation}`);
    }
    lines.push('');
  }

  if (!report.diff) {
    const unknownLayers = buildUnknownLayers(report.scanScope.includeUserHome);
    lines.push('## Missing Evidence / UNKNOWN Layers');
    lines.push('');
    for (const layer of unknownLayers) {
      lines.push(`- **[${layer.status}]** \`${layer.layer}\`: ${layer.reason}`);
    }
    lines.push('');
  }

  lines.push(`> Disclaimer: ${report.disclaimer}`);
  lines.push('');
  return lines.join('\n');
}

// ============================================================================
// Unified Diff Generator (--patch, stdout-only, NEVER writes to disk)
// ============================================================================

function splitLinesPreserveMeta(text) {
  if (text === '') return { lines: [], eol: '\n', hasTrailingNewline: false };
  const eol = text.includes('\r\n') ? '\r\n' : '\n';
  const hasTrailingNewline = text.endsWith('\n');
  const raw = text.split('\n');
  if (hasTrailingNewline) raw.pop();
  return { lines: raw, eol, hasTrailingNewline };
}

function lcsDiffOps(oldLines, newLines, forceLastOldDiff = false) {
  const m = oldLines.length;
  const n = newLines.length;
  const eq = (i, j) => {
    if (forceLastOldDiff && i === m - 1) return false;
    return oldLines[i] === newLines[j];
  };
  const dp = Array.from({ length: m + 1 }, () => new Uint32Array(n + 1));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (eq(i, j)) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
      }
    }
  }

  const ops = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (eq(i, j)) {
      ops.push({ type: ' ', text: oldLines[i], oldLine: i + 1, newLine: j + 1 });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      ops.push({ type: '-', text: oldLines[i], oldLine: i + 1, newLine: j + 1 });
      i++;
    } else {
      ops.push({ type: '+', text: newLines[j], oldLine: i + 1, newLine: j + 1 });
      j++;
    }
  }
  while (i < m) {
    ops.push({ type: '-', text: oldLines[i], oldLine: i + 1, newLine: j + 1 });
    i++;
  }
  while (j < n) {
    ops.push({ type: '+', text: newLines[j], oldLine: i + 1, newLine: j + 1 });
    j++;
  }
  return ops;
}

function generateUnifiedDiff(relPath, oldText, newText, fileExisted) {
  if (fileExisted && oldText === newText) return '';

  const oldMeta = splitLinesPreserveMeta(oldText);
  const newMeta = splitLinesPreserveMeta(newText);

  if (!fileExisted) {
    const out = [
      `diff --git a/${relPath} b/${relPath}`,
      'new file mode 100644',
      '--- /dev/null',
      `+++ b/${relPath}`,
      `@@ -0,0 +1,${newMeta.lines.length} @@`,
      ...newMeta.lines.map((l) => `+${l}`),
    ];
    return out.join('\n') + '\n';
  }

  const forceLastOldDiff = oldMeta.lines.length > 0 && !oldMeta.hasTrailingNewline && newMeta.hasTrailingNewline;
  const ops = lcsDiffOps(oldMeta.lines, newMeta.lines, forceLastOldDiff);
  const changeIndices = [];
  for (let idx = 0; idx < ops.length; idx++) {
    if (ops[idx].type !== ' ') changeIndices.push(idx);
  }
  if (changeIndices.length === 0) return '';

  const context = 3;
  const hunks = [];
  let hStart = Math.max(0, changeIndices[0] - context);
  let hEnd = Math.min(ops.length - 1, changeIndices[0] + context);

  for (let c = 1; c < changeIndices.length; c++) {
    const nextStart = Math.max(0, changeIndices[c] - context);
    const nextEnd = Math.min(ops.length - 1, changeIndices[c] + context);
    if (nextStart <= hEnd + 1) {
      hEnd = nextEnd;
    } else {
      hunks.push([hStart, hEnd]);
      hStart = nextStart;
      hEnd = nextEnd;
    }
  }
  hunks.push([hStart, hEnd]);

  const out = [
    `diff --git a/${relPath} b/${relPath}`,
    `--- a/${relPath}`,
    `+++ b/${relPath}`,
  ];

  for (const [start, end] of hunks) {
    const slice = ops.slice(start, end + 1);
    let oldCount = 0;
    let newCount = 0;
    let oldStart = slice[0].oldLine;
    let newStart = slice[0].newLine;
    for (const op of slice) {
      if (op.type === ' ') {
        oldCount++;
        newCount++;
      } else if (op.type === '-') {
        oldCount++;
      } else if (op.type === '+') {
        newCount++;
      }
    }
    if (oldCount === 0) oldStart = Math.max(0, oldStart - 1);
    if (newCount === 0) newStart = Math.max(0, newStart - 1);

    out.push(`@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`);
    for (let k = 0; k < slice.length; k++) {
      const op = slice[k];
      out.push(`${op.type}${op.text}`);
      const isLastOldLine = op.type !== '+' && op.oldLine === oldMeta.lines.length;
      if (isLastOldLine && !oldMeta.hasTrailingNewline && oldMeta.lines.length > 0 && op.type === '-') {
        out.push('\\ No newline at end of file');
      }
    }
  }

  return out.join('\n') + '\n';
}

function detectJsonIndent(raw) {
  const m = raw.match(/\n([ \t]+)"/);
  if (m) return m[1];
  return '  ';
}

function buildClaudeSettingsPatch(ctx) {
  const missingDenies = [
    ...ctx.repoMissingSecretDenies,
    ...ctx.repoMissingDestructiveDenies,
    ...ctx.repoMissingVerifierDenies,
  ];
  const uniqueMissing = [...new Set(missingDenies)];
  if (uniqueMissing.length === 0) return '';

  // Case 1: .claude/settings.json does not exist yet
  if (!ctx.repoClaudeSettingsExists) {
    const newObj = {
      permissions: {
        deny: uniqueMissing,
      },
    };
    const newText = JSON.stringify(newObj, null, 2) + '\n';
    return generateUnifiedDiff('.claude/settings.json', '', newText, false);
  }

  // Case 2: .claude/settings.json exists and parsed cleanly
  if (!ctx.repoClaudeSettingsParsed || ctx.repoClaudeSettingsRaw === null) {
    return '';
  }

  const cloned = structuredClone(ctx.repoClaudeSettingsParsed);
  if (typeof cloned.permissions !== 'object' || cloned.permissions === null || Array.isArray(cloned.permissions)) {
    cloned.permissions = {};
  }
  const existingDeny = Array.isArray(cloned.permissions.deny) ? [...cloned.permissions.deny] : [];
  for (const rule of uniqueMissing) {
    if (!existingDeny.includes(rule)) existingDeny.push(rule);
  }
  cloned.permissions.deny = existingDeny;

  const indent = detectJsonIndent(ctx.repoClaudeSettingsRaw);
  const eol = ctx.repoClaudeSettingsRaw.includes('\r\n') ? '\r\n' : '\n';
  const newText = JSON.stringify(cloned, null, indent).replace(/\n/g, eol) + eol;

  return generateUnifiedDiff('.claude/settings.json', ctx.repoClaudeSettingsRaw, newText, true);
}

function buildGitignorePatch(ctx) {
  const missing = [
    ...ctx.repoMissingGitignoreEnv,
    ...ctx.repoMissingGitignoreKeys,
    ...ctx.repoMissingGitignoreLocal,
  ];
  const uniqueMissing = [...new Set(missing)];
  if (uniqueMissing.length === 0) return '';

  const block = [
    '# Agent Permission Auditor: local secret and AI config ignores',
    ...uniqueMissing,
  ].join('\n');

  if (!ctx.repoGitignoreExists || ctx.repoGitignoreRaw === null) {
    return generateUnifiedDiff('.gitignore', '', block + '\n', false);
  }

  const raw = ctx.repoGitignoreRaw;
  const eol = raw.includes('\r\n') ? '\r\n' : '\n';
  const needsSep = raw.length > 0 && !raw.endsWith('\n');
  const prefix = raw.length === 0 ? '' : needsSep ? `${raw}${eol}${eol}` : raw.endsWith(`${eol}${eol}`) ? raw : `${raw}${eol}`;
  const newText = `${prefix}${block.replace(/\n/g, eol)}${eol}`;
  return generateUnifiedDiff('.gitignore', raw, newText, true);
}

function renderPatchOutput(ctx) {
  const parts = [];
  const claudeDiff = buildClaudeSettingsPatch(ctx);
  if (claudeDiff) parts.push(claudeDiff);
  const gitignoreDiff = buildGitignorePatch(ctx);
  if (gitignoreDiff) parts.push(gitignoreDiff);

  if (parts.length === 0) {
    return '# No patchable static config changes needed.\n';
  }
  return parts.join('\n');
}

// ============================================================================
// Main Audit Orchestrator & CLI Entrypoint
// ============================================================================

function evaluateFallbackDowngradeExposure(ctx) {
  if (ctx.fallbackConfigs.length === 0 || ctx.untrustedNetworkSurfaces.length === 0) return;
  const surfaceSummary = ctx.untrustedNetworkSurfaces
    .slice(0, 3)
    .map((s) => `${s.label} (${s.file})`)
    .join(', ');
  for (const fb of ctx.fallbackConfigs) {
    ctx.addFinding({
      ruleId: 'APA-206',
      scanner: fb.scanner,
      defaultSeverity: 'MEDIUM',
      strictSeverity: 'HIGH',
      enforcement: ENFORCEMENT_RUNTIME,
      file: fb.file,
      line: fb.line,
      evidence: `Automatic model fallback (${fb.detail}) co-located with untrusted web/network surface: ${surfaceSummary}`,
      message:
        'Automatic model fallback/downgrade enabled alongside untrusted web/browser/fetch MCP servers or broad network tools; attacker-controlled content can force a downgrade to an older model more vulnerable to prompt injection.',
      remediation:
        'Disable automatic fallback/downgrade on untrusted surfaces and handle stop_reason: "refusal" explicitly instead of silently downgrading models.',
      patchable: false,
    });
  }
}

export function runAudit(targetDir, options = {}) {
  const start = performance.now();
  const realRoot = fs.realpathSync(targetDir);
  const includeUserHome = Boolean(options.includeUserHome);
  let realHome = null;
  if (includeUserHome) {
    const homeCandidate = process.env.HOME || os.homedir();
    if (homeCandidate && fs.existsSync(homeCandidate)) {
      realHome = fs.realpathSync(homeCandidate);
    }
  }

  const ctx = createAuditContext({
    strict: Boolean(options.strict),
    includeUserHome,
    failOn: options.failOn || 'high',
  });

  // Execute all 7 deterministic read-only scanners in order
  runClaudeSettingsScanner(ctx, realRoot, realHome);
  runMcpConfigsScanner(ctx, realRoot, realHome);
  runIdeRulesScanner(ctx, realRoot, realHome);
  runCodexConfigsScanner(ctx, realRoot, realHome);
  evaluateFallbackDowngradeExposure(ctx);
  runAiGithubActionsScanner(ctx, realRoot);
  runVerifierSelfEditScanner(ctx, realRoot);
  runGitignoreGapsScanner(ctx, realRoot);

  const durationMs = Math.max(0, Math.round(performance.now() - start));
  const report = buildPostureReport(ctx, durationMs);
  return { report, ctx };
}

function printHelp() {
  process.stdout.write(
    [
      'Agent Permission Auditor (v1.2.1) - Read-only AI agent config posture audit',
      '',
      'Usage:',
      '  node scripts/perm_audit.mjs [targetDir] [options]',
      '',
      'Options:',
      '  --strict               Enterprise/AppSec strictness profile (default: pragmatic "default" profile)',
      '  --include-user-home    Explicitly opt in to auditing global ~/.claude, ~/.cursor, ~/.codex configs',
      '  --diff-dir <baseDir>   Cross-revision permission diff comparing baseline directory against targetDir',
      '  --max-findings <n>     Cap displayed findings to top N highest-signal risks (default: 10 in Markdown)',
      '  --all                  Show all findings in Markdown without the default top-10 cap',
      '  --json                 Emit canonical JSON posture report (schema: agent-permission-posture/1.0.0)',
      '  --patch                Emit unified diff to stdout for .claude/settings.json and .gitignore (NEVER auto-applied)',
      '  --fail-on <level>      Exit 1 threshold: critical | high | medium (default: high)',
      '  --help                 Print usage and exit 0',
      '',
    ].join('\n'),
  );
}

function parsePositiveInt(raw, flagName) {
  if (!raw || !/^\d+$/.test(raw)) {
    return { error: `Invalid ${flagName} value. Expected a positive integer >= 1.` };
  }
  const n = Number.parseInt(raw, 10);
  if (!Number.isSafeInteger(n) || n < 1) {
    return { error: `Invalid ${flagName} value. Expected a positive integer >= 1.` };
  }
  return { value: n };
}

function parseCliArgs(argv) {
  const opts = {
    targetDir: '.',
    strict: false,
    includeUserHome: false,
    diffDir: null,
    maxFindings: null,
    all: false,
    json: false,
    patch: false,
    failOn: 'high',
    help: false,
  };
  let positionalSeen = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      opts.help = true;
      continue;
    }
    if (arg === '--strict') {
      opts.strict = true;
      continue;
    }
    if (arg === '--include-user-home') {
      opts.includeUserHome = true;
      continue;
    }
    if (arg === '--all') {
      opts.all = true;
      continue;
    }
    if (arg === '--json') {
      opts.json = true;
      continue;
    }
    if (arg === '--patch') {
      opts.patch = true;
      continue;
    }
    if (arg === '--diff-dir') {
      const val = argv[++i];
      if (!val || val.startsWith('-')) {
        return { error: 'Missing directory path for --diff-dir.' };
      }
      opts.diffDir = val;
      continue;
    }
    if (arg.startsWith('--diff-dir=')) {
      const val = arg.slice('--diff-dir='.length);
      if (!val) {
        return { error: 'Missing directory path for --diff-dir.' };
      }
      opts.diffDir = val;
      continue;
    }
    if (arg === '--max-findings') {
      const parsed = parsePositiveInt(argv[++i], '--max-findings');
      if (parsed.error) return { error: parsed.error };
      opts.maxFindings = parsed.value;
      continue;
    }
    if (arg.startsWith('--max-findings=')) {
      const parsed = parsePositiveInt(arg.slice('--max-findings='.length), '--max-findings');
      if (parsed.error) return { error: parsed.error };
      opts.maxFindings = parsed.value;
      continue;
    }
    if (arg === '--fail-on') {
      const val = argv[++i];
      if (!val || !(val.toLowerCase() in FAIL_ON_LEVELS)) {
        return { error: 'Invalid --fail-on value. Expected one of: critical, high, medium.' };
      }
      opts.failOn = val.toLowerCase();
      continue;
    }
    if (arg.startsWith('--fail-on=')) {
      const val = arg.slice('--fail-on='.length).toLowerCase();
      if (!(val in FAIL_ON_LEVELS)) {
        return { error: 'Invalid --fail-on value. Expected one of: critical, high, medium.' };
      }
      opts.failOn = val;
      continue;
    }
    if (arg.startsWith('-')) {
      return { error: `Unknown option: ${arg}` };
    }
    if (positionalSeen) {
      return { error: `Unexpected extra positional argument: ${arg}` };
    }
    opts.targetDir = arg;
    positionalSeen = true;
  }

  if (opts.json && opts.patch) {
    return { error: 'Cannot combine --json and --patch in the same invocation.' };
  }
  if (opts.diffDir && opts.patch) {
    return { error: 'Cannot combine --diff-dir and --patch in the same invocation.' };
  }
  if (opts.all && opts.maxFindings !== null) {
    return { error: 'Cannot combine --all and --max-findings in the same invocation.' };
  }
  return { opts };
}

function main() {
  const { opts, error } = parseCliArgs(process.argv.slice(2));
  if (error) {
    process.stderr.write(`Error: ${error}\nRun with --help for usage.\n`);
    process.exit(2);
  }
  if (opts.help) {
    printHelp();
    process.exit(0);
  }

  let stat;
  try {
    stat = fs.statSync(opts.targetDir);
  } catch {
    process.stderr.write('Error: Target directory does not exist or is not readable.\n');
    process.exit(2);
  }
  if (!stat.isDirectory()) {
    process.stderr.write('Error: Target path is not a directory.\n');
    process.exit(2);
  }

  let baseResult = null;
  if (opts.diffDir) {
    let baseStat;
    try {
      baseStat = fs.statSync(opts.diffDir);
    } catch {
      process.stderr.write('Error: Baseline --diff-dir directory does not exist or is not readable.\n');
      process.exit(2);
    }
    if (!baseStat.isDirectory()) {
      process.stderr.write('Error: Baseline --diff-dir path is not a directory.\n');
      process.exit(2);
    }
    baseResult = runAudit(opts.diffDir, opts);
  }

  const targetResult = runAudit(opts.targetDir, opts);
  const { report, ctx } = targetResult;

  if (baseResult) {
    report.diff = computePermissionDiff(baseResult, targetResult, opts.includeUserHome);
  }

  if (opts.patch) {
    const patchText = renderPatchOutput(ctx);
    process.stdout.write(patchText);
    process.exit(0);
  }

  if (opts.json) {
    const outReport =
      opts.maxFindings !== null
        ? {
            ...report,
            findings: report.findings.slice(0, opts.maxFindings),
            displayCap: {
              maxFindings: opts.maxFindings,
              shown: Math.min(opts.maxFindings, report.findings.length),
              total: report.findings.length,
              truncated: report.findings.length > opts.maxFindings,
            },
          }
        : report;
    process.stdout.write(JSON.stringify(outReport, null, 2) + '\n');
    process.exit(report.summary.exitCode);
  }

  process.stdout.write(
    renderMarkdownReport(report, {
      maxFindings: opts.maxFindings,
      all: opts.all,
    }),
  );
  process.exit(report.summary.exitCode);
}

const isDirectExecution =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isDirectExecution) {
  main();
}

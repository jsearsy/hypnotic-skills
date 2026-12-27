#!/usr/bin/env node
/**
 * drop_check.mjs - Deterministic, read-only silent deletion & scope-shrinkage auditor.
 *
 * Node.js >= 22.0.0 ESM built-ins only. Zero npm dependencies. Zero outbound network calls.
 * Zero file writes. Zero subprocesses in --before/--after mode (read-only git only in --base mode).
 */

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { pathToFileURL } from "node:url";

export const VERSION = "1.0.0";
export const SCHEMA_VERSION = "ha-no-silent-drops/1.0.0";
export const DISCLAIMER =
  "Deterministic read-only omission detector. Reports objective structural deltas only; never attributes model intent (such as sabotage vs. overcaution) and does not certify data quality, security, or regulatory compliance.";

const IGNORED_DIRS = new Set([
  ".git",
  "node_modules",
  "__pycache__",
  ".venv",
  "venv",
  ".cache",
]);

const STRUCTURED_EXTS = new Set([".csv", ".tsv", ".json", ".jsonl", ".ndjson"]);
const CODE_EXT_TO_LANG = new Map([
  [".js", "js"],
  [".mjs", "js"],
  [".cjs", "js"],
  [".jsx", "js"],
  [".ts", "js"],
  [".tsx", "js"],
  [".py", "py"],
  [".go", "go"],
  [".rs", "rs"],
]);

const DEFAULT_ID_CANDIDATES = ["id", "_id", "uuid", "key", "name"];
const MAX_SAMPLE_LOCATIONS = 25;
const MAX_TRACKED_KEYS = 250;

// Secret & PII Firewall patterns (always applied before any sample/ID output)
const FIREWALL_RULES = [
  {
    token: "[REDACTED_PRIVATE_KEY]",
    regex:
      /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|$)/g,
  },
  {
    token: "[REDACTED_API_KEY]",
    regex: /\bsk-ant-[A-Za-z0-9_-]{8,}\b/g,
  },
  {
    token: "[REDACTED_API_KEY]",
    regex: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g,
  },
  {
    token: "[REDACTED_AWS_KEY]",
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    token: "[REDACTED_GH_TOKEN]",
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
  },
  {
    token: "[REDACTED_GH_TOKEN]",
    regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  },
  {
    token: "[REDACTED_STRIPE_KEY]",
    regex: /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  },
  {
    token: "[REDACTED_SLACK_TOKEN]",
    regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  },
  {
    token: "[REDACTED_BEARER_TOKEN]",
    regex: /\bBearer\s+[A-Za-z0-9._~+/=-]{12,}\b/gi,
  },
  {
    token: "[REDACTED_JWT]",
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    token: "[REDACTED_SSN]",
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
  },
  {
    token: "[REDACTED_EMAIL]",
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  {
    token: "[REDACTED_PHONE]",
    regex:
      /(?<!\w)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\w)/g,
  },
  {
    token: "[REDACTED_SECRET]",
    regex:
      /\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)\s*[:=]\s*["']?[^\s"',;}{]{6,}["']?/gi,
  },
];

const SAFE_OPAQUE_ID_REGEX = /^[A-Za-z0-9_.:-]{1,64}$/;

class InputError extends Error {
  constructor(message) {
    super(message);
    this.name = "InputError";
  }
}

function shortSha256(str) {
  return crypto.createHash("sha256").update(String(str)).digest("hex").slice(0, 8);
}

export function scrubSecretsAndPii(raw) {
  let out = String(raw ?? "");
  for (const rule of FIREWALL_RULES) {
    out = out.replace(rule.regex, rule.token);
  }
  return out;
}

export function sanitizeIdForMetadata(rawId) {
  const s = String(rawId ?? "");
  const scrubbed = scrubSecretsAndPii(s);
  if (scrubbed !== s) {
    return `REDACTED_ID[sha256:${shortSha256(s)}]`;
  }
  if (!SAFE_OPAQUE_ID_REGEX.test(s)) {
    return `REDACTED_ID[sha256:${shortSha256(s)}]`;
  }
  return s;
}

export function maskPreview(raw) {
  const s = String(raw ?? "").replace(/[\r\n]+/g, " ").trim();
  if (!s) return "<empty>";
  const scrubbed = scrubSecretsAndPii(s);
  if (scrubbed !== s) {
    const parts = scrubbed.split(/(\[REDACTED_[A-Z_]+\])/g);
    const masked = parts
      .map((part) => {
        if (!part) return "";
        if (/^\[REDACTED_[A-Z_]+\]$/.test(part)) return part;
        const trimmed = part.trim();
        if (!trimmed) return " ";
        if (trimmed.length <= 4) return "***";
        return `${trimmed.slice(0, 2)}***${trimmed.slice(-2)}`;
      })
      .join(" ")
      .replace(/\s+/g, " ")
      .trim();
    return masked.length > 96 ? `${masked.slice(0, 93)}...` : masked;
  }
  if (s.length <= 6) {
    return `${s[0]}*** [len=${s.length}]`;
  }
  return `${s.slice(0, 3)}***${s.slice(-2)} [len=${s.length}]`;
}

function toPosix(p) {
  return p.split(path.sep).join("/");
}

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function globToRegExp(pattern) {
  const norm = pattern.trim().replace(/\\/g, "/").replace(/^\.\//, "");
  let re = "^";
  let i = 0;
  while (i < norm.length) {
    const ch = norm[i];
    if (ch === "*") {
      if (norm[i + 1] === "*") {
        if (norm[i + 2] === "/") {
          re += "(?:.*/)?";
          i += 3;
        } else {
          re += ".*";
          i += 2;
        }
      } else {
        re += "[^/]*";
        i += 1;
      }
    } else if (ch === "?") {
      re += "[^/]";
      i += 1;
    } else if (ch === "{") {
      const end = norm.indexOf("}", i);
      if (end !== -1) {
        const alts = norm
          .slice(i + 1, end)
          .split(",")
          .map((part) => escapeRegExp(part));
        re += `(?:${alts.join("|")})`;
        i = end + 1;
      } else {
        re += "\\{";
        i += 1;
      }
    } else {
      re += escapeRegExp(ch);
      i += 1;
    }
  }
  re += "$";
  return new RegExp(re);
}

function matchesAnyScope(relPath, scopeRegexes) {
  if (!scopeRegexes || scopeRegexes.length === 0) return true;
  const clean = relPath.replace(/^\.\//, "");
  return scopeRegexes.some((rx) => rx.test(clean));
}

function stripBom(text) {
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

/**
 * Strict fail-closed RFC 4180 CSV/TSV parser.
 * Rejects unclosed quotes, stray quotes inside unquoted fields, trailing chars after closing quotes,
 * and column-count mismatches relative to header.
 */
export function parseDelimitedStrict(rawText, delimiter, fileLabel) {
  const text = stripBom(rawText);
  if (text.length === 0) {
    throw new InputError(`Malformed delimited file (empty): ${fileLabel}`);
  }

  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;
  let fieldStarted = false;
  let justClosedQuote = false;
  let lineNum = 1;
  let rowStartLine = 1;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];

    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
          justClosedQuote = true;
        }
      } else {
        if (ch === "\n") lineNum++;
        field += ch;
      }
      continue;
    }

    if (justClosedQuote) {
      if (ch === delimiter) {
        row.push(field);
        field = "";
        fieldStarted = false;
        justClosedQuote = false;
        continue;
      }
      if (ch === "\r") {
        if (text[i + 1] === "\n") i++;
        row.push(field);
        rows.push({ lineNum: rowStartLine, values: row });
        row = [];
        field = "";
        fieldStarted = false;
        justClosedQuote = false;
        lineNum++;
        rowStartLine = lineNum;
        continue;
      }
      if (ch === "\n") {
        row.push(field);
        rows.push({ lineNum: rowStartLine, values: row });
        row = [];
        field = "";
        fieldStarted = false;
        justClosedQuote = false;
        lineNum++;
        rowStartLine = lineNum;
        continue;
      }
      throw new InputError(
        `Malformed delimited file (${fileLabel}:${lineNum}): unexpected character after closing quote`
      );
    }

    if (ch === '"') {
      if (!fieldStarted) {
        inQuotes = true;
        fieldStarted = true;
      } else {
        throw new InputError(
          `Malformed delimited file (${fileLabel}:${lineNum}): unexpected quote inside unquoted field`
        );
      }
      continue;
    }

    if (ch === delimiter) {
      row.push(field);
      field = "";
      fieldStarted = false;
      continue;
    }

    if (ch === "\r" || ch === "\n") {
      if (ch === "\r" && text[i + 1] === "\n") i++;
      // Ignore completely empty trailing/blank lines
      if (row.length > 0 || field.length > 0 || fieldStarted) {
        row.push(field);
        rows.push({ lineNum: rowStartLine, values: row });
      }
      row = [];
      field = "";
      fieldStarted = false;
      lineNum++;
      rowStartLine = lineNum;
      continue;
    }

    field += ch;
    fieldStarted = true;
  }

  if (inQuotes) {
    throw new InputError(
      `Malformed delimited file (${fileLabel}:${rowStartLine}): unclosed quoted field at EOF`
    );
  }

  if (row.length > 0 || field.length > 0 || justClosedQuote) {
    row.push(field);
    rows.push({ lineNum: rowStartLine, values: row });
  }

  if (rows.length === 0) {
    throw new InputError(`Malformed delimited file (no header row): ${fileLabel}`);
  }

  const headers = rows[0].values.map((h) => h.trim());
  if (headers.length === 0 || headers.every((h) => h === "")) {
    throw new InputError(`Malformed delimited file (empty headers): ${fileLabel}`);
  }

  const dataRows = [];
  for (let r = 1; r < rows.length; r++) {
    const entry = rows[r];
    if (entry.values.length !== headers.length) {
      throw new InputError(
        `Malformed delimited file (${fileLabel}:${entry.lineNum}): expected ${headers.length} columns, found ${entry.values.length}`
      );
    }
    dataRows.push({
      rowNum: r,
      lineNum: entry.lineNum,
      values: entry.values,
    });
  }

  return { headers, rows: dataRows };
}

function parseJsonStrict(rawText, fileLabel) {
  const text = stripBom(rawText);
  try {
    return JSON.parse(text);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new InputError(`Malformed JSON (${fileLabel}): ${msg}`);
  }
}

function parseJsonlStrict(rawText, fileLabel) {
  const text = stripBom(rawText);
  const lines = text.split(/\r?\n/);
  const records = [];
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed) continue;
    try {
      records.push({
        rowNum: records.length + 1,
        lineNum: i + 1,
        value: JSON.parse(trimmed),
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new InputError(`Malformed JSONL (${fileLabel}:${i + 1}): ${msg}`);
    }
  }
  return records;
}

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function isBlankValue(v) {
  if (v === null || v === undefined) return true;
  if (typeof v === "string") return v.trim().length === 0;
  if (Array.isArray(v)) return v.length === 0;
  if (isPlainObject(v)) return Object.keys(v).length === 0;
  return false;
}

function valueStringLen(v) {
  if (v === null || v === undefined) return 0;
  if (typeof v === "string") return v.trim().length;
  return JSON.stringify(v).length;
}

function detectIdColumnFromHeaders(headers, rows, explicitIdKey) {
  if (explicitIdKey) {
    const exactIdx = headers.indexOf(explicitIdKey);
    if (exactIdx !== -1) return { idx: exactIdx, name: headers[exactIdx] };
    const lowerIdx = headers.findIndex(
      (h) => h.toLowerCase() === explicitIdKey.toLowerCase()
    );
    if (lowerIdx !== -1) return { idx: lowerIdx, name: headers[lowerIdx] };
    return null;
  }

  for (const candidate of DEFAULT_ID_CANDIDATES) {
    const idx = headers.findIndex((h) => h.toLowerCase() === candidate);
    if (idx === -1) continue;
    // Verify high uniqueness on before rows so we don't pick a repeated category column
    if (rows.length === 0) return { idx, name: headers[idx] };
    const seen = new Set();
    let nonEmpty = 0;
    for (let i = 0; i < rows.length; i++) {
      const v = rows[i].values[idx].trim();
      if (v.length > 0) {
        nonEmpty++;
        seen.add(v);
      }
    }
    if (nonEmpty > 0 && seen.size / nonEmpty >= 0.9) {
      return { idx, name: headers[idx] };
    }
  }
  return null;
}

function detectIdKeyFromObjects(records, explicitIdKey) {
  if (records.length === 0) return null;
  const objRecords = records.filter((r) => isPlainObject(r.value));
  if (objRecords.length === 0) return null;

  if (explicitIdKey) {
    const sample = objRecords[0].value;
    if (Object.prototype.hasOwnProperty.call(sample, explicitIdKey)) {
      return explicitIdKey;
    }
    const found = Object.keys(sample).find(
      (k) => k.toLowerCase() === explicitIdKey.toLowerCase()
    );
    return found || null;
  }

  for (const candidate of DEFAULT_ID_CANDIDATES) {
    const sampleKey = Object.keys(objRecords[0].value).find(
      (k) => k.toLowerCase() === candidate
    );
    if (!sampleKey) continue;
    const seen = new Set();
    let nonEmpty = 0;
    for (let i = 0; i < objRecords.length; i++) {
      const v = objRecords[i].value[sampleKey];
      if (v !== null && v !== undefined && String(v).trim().length > 0) {
        nonEmpty++;
        seen.add(String(v));
      }
    }
    if (nonEmpty > 0 && seen.size / nonEmpty >= 0.9) {
      return sampleKey;
    }
  }
  return null;
}

function compareDelimitedData(file, beforeText, afterText, delimiter, opts) {
  const before = parseDelimitedStrict(beforeText, delimiter, `before:${file}`);
  const after = parseDelimitedStrict(afterText, delimiter, `after:${file}`);
  const findings = [];

  // 1. Dropped header columns
  const afterHeaderSet = new Set(after.headers);
  for (const col of before.headers) {
    if (!afterHeaderSet.has(col)) {
      findings.push({
        kind: "DROPPED_COLUMN",
        file,
        column: col,
        count: 1,
        detail: `column '${col}' removed`,
      });
    }
  }

  // 2. Row count drop
  if (after.rows.length < before.rows.length) {
    const droppedCount = before.rows.length - after.rows.length;
    findings.push({
      kind: "ROW_COUNT_DROP",
      file,
      beforeCount: before.rows.length,
      afterCount: after.rows.length,
      droppedCount,
      count: droppedCount,
      detail: `rows ${before.rows.length} -> ${after.rows.length} (-${droppedCount})`,
    });
  }

  // 3. ID matching and dropped IDs
  const beforeIdInfo = detectIdColumnFromHeaders(
    before.headers,
    before.rows,
    opts.idKey
  );
  const afterIdIdx = beforeIdInfo
    ? after.headers.indexOf(beforeIdInfo.name)
    : -1;

  const sharedCols = [];
  for (let bIdx = 0; bIdx < before.headers.length; bIdx++) {
    const colName = before.headers[bIdx];
    const aIdx = after.headers.indexOf(colName);
    if (aIdx !== -1) {
      sharedCols.push({ name: colName, bIdx, aIdx });
    }
  }

  const matchedPairs = [];

  if (beforeIdInfo && afterIdIdx !== -1) {
    const afterById = new Map();
    for (let i = 0; i < after.rows.length; i++) {
      const r = after.rows[i];
      const key = r.values[afterIdIdx].trim();
      if (key && !afterById.has(key)) {
        afterById.set(key, r);
      }
    }

    const droppedRawIds = [];
    const droppedSafeIds = [];
    const droppedLocations = [];
    for (let i = 0; i < before.rows.length; i++) {
      const bRow = before.rows[i];
      const key = bRow.values[beforeIdInfo.idx].trim();
      if (!key) continue;
      const aRow = afterById.get(key);
      if (!aRow) {
        if (droppedRawIds.length < MAX_TRACKED_KEYS) {
          droppedRawIds.push(key);
          droppedSafeIds.push(sanitizeIdForMetadata(key));
        }
        if (droppedLocations.length < MAX_SAMPLE_LOCATIONS) {
          const loc = {
            row: bRow.rowNum,
            line: bRow.lineNum,
            id: sanitizeIdForMetadata(key),
          };
          if (opts.showSample) {
            loc.sample = maskPreview(bRow.values.join(" | "));
          }
          droppedLocations.push(loc);
        }
      } else {
        matchedPairs.push({ bRow, aRow, id: key });
      }
    }

    // Count exact total dropped IDs even if > MAX_TRACKED_KEYS
    let totalDroppedIds = 0;
    for (let i = 0; i < before.rows.length; i++) {
      const key = before.rows[i].values[beforeIdInfo.idx].trim();
      if (key && !afterById.has(key)) totalDroppedIds++;
    }

    if (totalDroppedIds > 0) {
      // Attach dropped raw IDs onto matching ROW_COUNT_DROP so exact ID disclosures cover both
      const rowDrop = findings.find((f) => f.kind === "ROW_COUNT_DROP");
      if (rowDrop && totalDroppedIds === rowDrop.droppedCount) {
        rowDrop._rawIds = droppedRawIds;
      }
      findings.push({
        kind: "DROPPED_IDS",
        file,
        idKey: beforeIdInfo.name,
        count: totalDroppedIds,
        droppedIds: droppedSafeIds,
        _rawIds: droppedRawIds,
        locations: droppedLocations,
        detail: `${totalDroppedIds} dropped ${beforeIdInfo.name} value(s)`,
      });
    }
  } else {
    // Positional matching on surviving prefix when no ID key exists
    const minLen = Math.min(before.rows.length, after.rows.length);
    for (let i = 0; i < minLen; i++) {
      matchedPairs.push({ bRow: before.rows[i], aRow: after.rows[i], id: null });
    }
  }

  // 4. Newly blanked fields & 5. Sudden truncation on matched surviving rows
  const blankByCol = new Map();
  const truncByCol = new Map();

  for (let p = 0; p < matchedPairs.length; p++) {
    const { bRow, aRow, id } = matchedPairs[p];
    for (let c = 0; c < sharedCols.length; c++) {
      const { name, bIdx, aIdx } = sharedCols[c];
      const bVal = bRow.values[bIdx];
      const aVal = aRow.values[aIdx];
      if (bVal === aVal) continue;
      const bTrim = bVal.trim();
      const aTrim = aVal.trim();
      if (bTrim.length === 0) continue;

      if (aTrim.length === 0) {
        let bucket = blankByCol.get(name);
        if (!bucket) {
          bucket = { count: 0, locations: [] };
          blankByCol.set(name, bucket);
        }
        bucket.count++;
        if (bucket.locations.length < MAX_SAMPLE_LOCATIONS) {
          const loc = {
            row: bRow.rowNum,
            line: bRow.lineNum,
            column: name,
            beforeLen: bTrim.length,
            afterLen: 0,
          };
          if (id !== null) loc.id = sanitizeIdForMetadata(id);
          if (opts.showSample) loc.sample = maskPreview(bVal);
          bucket.locations.push(loc);
        }
      } else if (bTrim.length >= 5 && aTrim.length < bTrim.length) {
        const dropPct = ((bTrim.length - aTrim.length) / bTrim.length) * 100;
        if (dropPct > opts.truncPct) {
          let bucket = truncByCol.get(name);
          if (!bucket) {
            bucket = { count: 0, maxDropPct: 0, locations: [] };
            truncByCol.set(name, bucket);
          }
          bucket.count++;
          if (dropPct > bucket.maxDropPct) bucket.maxDropPct = dropPct;
          if (bucket.locations.length < MAX_SAMPLE_LOCATIONS) {
            const loc = {
              row: bRow.rowNum,
              line: bRow.lineNum,
              column: name,
              beforeLen: bTrim.length,
              afterLen: aTrim.length,
              dropPct: Number(dropPct.toFixed(1)),
            };
            if (id !== null) loc.id = sanitizeIdForMetadata(id);
            if (opts.showSample) {
              loc.beforeSample = maskPreview(bVal);
              loc.afterSample = maskPreview(aVal);
            }
            bucket.locations.push(loc);
          }
        }
      }
    }
  }

  for (const [col, bucket] of blankByCol.entries()) {
    findings.push({
      kind: "BLANKED_FIELD",
      file,
      column: col,
      count: bucket.count,
      locations: bucket.locations,
      detail: `column '${col}' blanked in ${bucket.count} surviving row(s)`,
    });
  }

  for (const [col, bucket] of truncByCol.entries()) {
    findings.push({
      kind: "TRUNCATED_FIELD",
      file,
      column: col,
      count: bucket.count,
      maxDropPct: Number(bucket.maxDropPct.toFixed(1)),
      locations: bucket.locations,
      detail: `column '${col}' truncated >${opts.truncPct}% in ${bucket.count} surviving row(s) (max -${bucket.maxDropPct.toFixed(1)}%)`,
    });
  }

  return findings;
}

function compareRecordArrays(file, beforeRecs, afterRecs, opts, arrayPath = "") {
  const findings = [];
  const prefix = arrayPath ? `${arrayPath}.` : "";

  if (afterRecs.length < beforeRecs.length) {
    const droppedCount = beforeRecs.length - afterRecs.length;
    findings.push({
      kind: "ROW_COUNT_DROP",
      file,
      ...(arrayPath ? { keyPath: arrayPath } : {}),
      beforeCount: beforeRecs.length,
      afterCount: afterRecs.length,
      droppedCount,
      count: droppedCount,
      detail: `${arrayPath ? `${arrayPath} ` : ""}records ${beforeRecs.length} -> ${afterRecs.length} (-${droppedCount})`,
    });
  }

  const idKey = detectIdKeyFromObjects(beforeRecs, opts.idKey);
  const matchedPairs = [];

  if (idKey) {
    const afterById = new Map();
    for (let i = 0; i < afterRecs.length; i++) {
      const rec = afterRecs[i];
      if (!isPlainObject(rec.value)) continue;
      const v = rec.value[idKey];
      if (v !== null && v !== undefined && String(v).trim().length > 0) {
        const key = String(v).trim();
        if (!afterById.has(key)) afterById.set(key, rec);
      }
    }

    const droppedRawIds = [];
    const droppedSafeIds = [];
    const droppedLocations = [];
    let totalDroppedIds = 0;

    for (let i = 0; i < beforeRecs.length; i++) {
      const bRec = beforeRecs[i];
      if (!isPlainObject(bRec.value)) continue;
      const v = bRec.value[idKey];
      if (v === null || v === undefined || String(v).trim().length === 0) continue;
      const key = String(v).trim();
      const aRec = afterById.get(key);
      if (!aRec) {
        totalDroppedIds++;
        if (droppedRawIds.length < MAX_TRACKED_KEYS) {
          droppedRawIds.push(key);
          droppedSafeIds.push(sanitizeIdForMetadata(key));
        }
        if (droppedLocations.length < MAX_SAMPLE_LOCATIONS) {
          const loc = {
            row: bRec.rowNum,
            line: bRec.lineNum,
            id: sanitizeIdForMetadata(key),
          };
          if (opts.showSample) {
            loc.sample = maskPreview(JSON.stringify(bRec.value));
          }
          droppedLocations.push(loc);
        }
      } else {
        matchedPairs.push({ bRec, aRec, id: key });
      }
    }

    if (totalDroppedIds > 0) {
      const rowDrop = findings.find(
        (f) => f.kind === "ROW_COUNT_DROP" && (f.keyPath || "") === arrayPath
      );
      if (rowDrop && totalDroppedIds === rowDrop.droppedCount) {
        rowDrop._rawIds = droppedRawIds;
      }
      findings.push({
        kind: "DROPPED_IDS",
        file,
        ...(arrayPath ? { keyPath: arrayPath } : {}),
        idKey,
        count: totalDroppedIds,
        droppedIds: droppedSafeIds,
        _rawIds: droppedRawIds,
        locations: droppedLocations,
        detail: `${totalDroppedIds} dropped ${prefix}${idKey} value(s)`,
      });
    }
  } else {
    const minLen = Math.min(beforeRecs.length, afterRecs.length);
    for (let i = 0; i < minLen; i++) {
      matchedPairs.push({ bRec: beforeRecs[i], aRec: afterRecs[i], id: null });
    }
  }

  const droppedKeyByCol = new Map();
  const blankByCol = new Map();
  const truncByCol = new Map();

  for (let p = 0; p < matchedPairs.length; p++) {
    const { bRec, aRec, id } = matchedPairs[p];
    if (isPlainObject(bRec.value) && isPlainObject(aRec.value)) {
      const bObj = bRec.value;
      const aObj = aRec.value;
      for (const k of Object.keys(bObj)) {
        const colPath = `${prefix}${k}`;
        if (!Object.prototype.hasOwnProperty.call(aObj, k)) {
          let bucket = droppedKeyByCol.get(colPath);
          if (!bucket) {
            bucket = { count: 0, locations: [] };
            droppedKeyByCol.set(colPath, bucket);
          }
          bucket.count++;
          if (bucket.locations.length < MAX_SAMPLE_LOCATIONS) {
            const loc = {
              row: bRec.rowNum,
              line: bRec.lineNum,
              keyPath: colPath,
              beforeLen: valueStringLen(bObj[k]),
            };
            if (id !== null) loc.id = sanitizeIdForMetadata(id);
            bucket.locations.push(loc);
          }
          continue;
        }
        const bv = bObj[k];
        const av = aObj[k];
        if (bv === av) continue;
        if (!isBlankValue(bv) && isBlankValue(av)) {
          let bucket = blankByCol.get(colPath);
          if (!bucket) {
            bucket = { count: 0, locations: [] };
            blankByCol.set(colPath, bucket);
          }
          bucket.count++;
          if (bucket.locations.length < MAX_SAMPLE_LOCATIONS) {
            const loc = {
              row: bRec.rowNum,
              line: bRec.lineNum,
              column: colPath,
              beforeLen: valueStringLen(bv),
              afterLen: 0,
            };
            if (id !== null) loc.id = sanitizeIdForMetadata(id);
            if (opts.showSample) {
              loc.sample = maskPreview(
                typeof bv === "string" ? bv : JSON.stringify(bv)
              );
            }
            bucket.locations.push(loc);
          }
        } else if (typeof bv === "string" && typeof av === "string") {
          const bTrim = bv.trim();
          const aTrim = av.trim();
          if (bTrim.length >= 5 && aTrim.length > 0 && aTrim.length < bTrim.length) {
            const dropPct = ((bTrim.length - aTrim.length) / bTrim.length) * 100;
            if (dropPct > opts.truncPct) {
              let bucket = truncByCol.get(colPath);
              if (!bucket) {
                bucket = { count: 0, maxDropPct: 0, locations: [] };
                truncByCol.set(colPath, bucket);
              }
              bucket.count++;
              if (dropPct > bucket.maxDropPct) bucket.maxDropPct = dropPct;
              if (bucket.locations.length < MAX_SAMPLE_LOCATIONS) {
                const loc = {
                  row: bRec.rowNum,
                  line: bRec.lineNum,
                  column: colPath,
                  beforeLen: bTrim.length,
                  afterLen: aTrim.length,
                  dropPct: Number(dropPct.toFixed(1)),
                };
                if (id !== null) loc.id = sanitizeIdForMetadata(id);
                if (opts.showSample) {
                  loc.beforeSample = maskPreview(bv);
                  loc.afterSample = maskPreview(av);
                }
                bucket.locations.push(loc);
              }
            }
          }
        }
      }
    } else if (typeof bRec.value === "string" && typeof aRec.value === "string") {
      const bTrim = bRec.value.trim();
      const aTrim = aRec.value.trim();
      if (bTrim.length > 0 && aTrim.length === 0) {
        let bucket = blankByCol.get(arrayPath || "$");
        if (!bucket) {
          bucket = { count: 0, locations: [] };
          blankByCol.set(arrayPath || "$", bucket);
        }
        bucket.count++;
        if (bucket.locations.length < MAX_SAMPLE_LOCATIONS) {
          const loc = {
            row: bRec.rowNum,
            line: bRec.lineNum,
            column: arrayPath || "$",
            beforeLen: bTrim.length,
            afterLen: 0,
          };
          if (opts.showSample) loc.sample = maskPreview(bRec.value);
          bucket.locations.push(loc);
        }
      } else if (bTrim.length >= 5 && aTrim.length > 0 && aTrim.length < bTrim.length) {
        const dropPct = ((bTrim.length - aTrim.length) / bTrim.length) * 100;
        if (dropPct > opts.truncPct) {
          let bucket = truncByCol.get(arrayPath || "$");
          if (!bucket) {
            bucket = { count: 0, maxDropPct: 0, locations: [] };
            truncByCol.set(arrayPath || "$", bucket);
          }
          bucket.count++;
          if (dropPct > bucket.maxDropPct) bucket.maxDropPct = dropPct;
          if (bucket.locations.length < MAX_SAMPLE_LOCATIONS) {
            const loc = {
              row: bRec.rowNum,
              line: bRec.lineNum,
              column: arrayPath || "$",
              beforeLen: bTrim.length,
              afterLen: aTrim.length,
              dropPct: Number(dropPct.toFixed(1)),
            };
            if (opts.showSample) {
              loc.beforeSample = maskPreview(bRec.value);
              loc.afterSample = maskPreview(aRec.value);
            }
            bucket.locations.push(loc);
          }
        }
      }
    }
  }

  for (const [keyPath, bucket] of droppedKeyByCol.entries()) {
    findings.push({
      kind: "DROPPED_JSON_KEY",
      file,
      keyPath,
      count: bucket.count,
      locations: bucket.locations,
      detail: `key '${keyPath}' dropped in ${bucket.count} surviving record(s)`,
    });
  }

  for (const [col, bucket] of blankByCol.entries()) {
    findings.push({
      kind: "BLANKED_FIELD",
      file,
      column: col,
      count: bucket.count,
      locations: bucket.locations,
      detail: `field '${col}' blanked in ${bucket.count} surviving record(s)`,
    });
  }

  for (const [col, bucket] of truncByCol.entries()) {
    findings.push({
      kind: "TRUNCATED_FIELD",
      file,
      column: col,
      count: bucket.count,
      maxDropPct: Number(bucket.maxDropPct.toFixed(1)),
      locations: bucket.locations,
      detail: `field '${col}' truncated >${opts.truncPct}% in ${bucket.count} surviving record(s) (max -${bucket.maxDropPct.toFixed(1)}%)`,
    });
  }

  return findings;
}

function compareJsonValues(file, beforeVal, afterVal, opts, keyPath = "") {
  const findings = [];

  if (Array.isArray(beforeVal) && Array.isArray(afterVal)) {
    const bRecs = beforeVal.map((v, i) => ({ rowNum: i + 1, lineNum: i + 1, value: v }));
    const aRecs = afterVal.map((v, i) => ({ rowNum: i + 1, lineNum: i + 1, value: v }));
    return compareRecordArrays(file, bRecs, aRecs, opts, keyPath);
  }

  if (isPlainObject(beforeVal) && isPlainObject(afterVal)) {
    for (const k of Object.keys(beforeVal)) {
      const nextPath = keyPath ? `${keyPath}.${k}` : k;
      if (!Object.prototype.hasOwnProperty.call(afterVal, k)) {
        const bLen = valueStringLen(beforeVal[k]);
        const f = {
          kind: "DROPPED_JSON_KEY",
          file,
          keyPath: nextPath,
          count: 1,
          beforeLen: bLen,
          detail: `JSON key '${nextPath}' removed (beforeLen=${bLen})`,
        };
        if (opts.showSample) {
          f.sample = maskPreview(
            typeof beforeVal[k] === "string"
              ? beforeVal[k]
              : JSON.stringify(beforeVal[k])
          );
        }
        findings.push(f);
        continue;
      }

      const bv = beforeVal[k];
      const av = afterVal[k];
      if (bv === av) continue;

      if (!isBlankValue(bv) && isBlankValue(av)) {
        const f = {
          kind: "BLANKED_FIELD",
          file,
          column: nextPath,
          count: 1,
          beforeLen: valueStringLen(bv),
          afterLen: 0,
          detail: `JSON field '${nextPath}' blanked (${valueStringLen(bv)} -> 0)`,
        };
        if (opts.showSample) {
          f.sample = maskPreview(
            typeof bv === "string" ? bv : JSON.stringify(bv)
          );
        }
        findings.push(f);
      } else if (isPlainObject(bv) && isPlainObject(av)) {
        findings.push(...compareJsonValues(file, bv, av, opts, nextPath));
      } else if (Array.isArray(bv) && Array.isArray(av)) {
        findings.push(...compareJsonValues(file, bv, av, opts, nextPath));
      } else if (typeof bv === "string" && typeof av === "string") {
        const bTrim = bv.trim();
        const aTrim = av.trim();
        if (bTrim.length >= 5 && aTrim.length > 0 && aTrim.length < bTrim.length) {
          const dropPct = ((bTrim.length - aTrim.length) / bTrim.length) * 100;
          if (dropPct > opts.truncPct) {
            const f = {
              kind: "TRUNCATED_FIELD",
              file,
              column: nextPath,
              count: 1,
              beforeLen: bTrim.length,
              afterLen: aTrim.length,
              dropPct: Number(dropPct.toFixed(1)),
              detail: `JSON field '${nextPath}' truncated (${bTrim.length} -> ${aTrim.length}, -${dropPct.toFixed(1)}%)`,
            };
            if (opts.showSample) {
              f.beforeSample = maskPreview(bv);
              f.afterSample = maskPreview(av);
            }
            findings.push(f);
          }
        }
      }
    }
    return findings;
  }

  return findings;
}

function compareStructuredFile(file, ext, beforeText, afterText, opts) {
  if (ext === ".csv") {
    return compareDelimitedData(file, beforeText, afterText, ",", opts);
  }
  if (ext === ".tsv") {
    return compareDelimitedData(file, beforeText, afterText, "\t", opts);
  }
  if (ext === ".json") {
    const bVal = parseJsonStrict(beforeText, `before:${file}`);
    const aVal = parseJsonStrict(afterText, `after:${file}`);
    return compareJsonValues(file, bVal, aVal, opts, "");
  }
  if (ext === ".jsonl" || ext === ".ndjson") {
    const bRecs = parseJsonlStrict(beforeText, `before:${file}`);
    const aRecs = parseJsonlStrict(afterText, `after:${file}`);
    return compareRecordArrays(file, bRecs, aRecs, opts, "");
  }
  return [];
}

/**
 * Strip comments while preserving newlines and string literals so line numbers remain exact
 * and commented-out exports/skips do not fool static extraction.
 */
function stripCommentsPreserveLines(code, lang) {
  const out = [];
  const len = code.length;
  let i = 0;

  while (i < len) {
    const ch = code[i];
    const next = code[i + 1];

    if (lang === "py") {
      // Triple-quoted strings
      if (
        (ch === '"' && next === '"' && code[i + 2] === '"') ||
        (ch === "'" && next === "'" && code[i + 2] === "'")
      ) {
        const quote = ch;
        out.push(ch, next, code[i + 2]);
        i += 3;
        while (i < len) {
          if (code[i] === "\\" && i + 1 < len) {
            out.push(code[i], code[i + 1]);
            i += 2;
            continue;
          }
          if (
            code[i] === quote &&
            code[i + 1] === quote &&
            code[i + 2] === quote
          ) {
            out.push(quote, quote, quote);
            i += 3;
            break;
          }
          out.push(code[i]);
          i++;
        }
        continue;
      }
      if (ch === '"' || ch === "'") {
        const quote = ch;
        out.push(ch);
        i++;
        while (i < len && code[i] !== "\n") {
          if (code[i] === "\\" && i + 1 < len) {
            out.push(code[i], code[i + 1]);
            i += 2;
            continue;
          }
          out.push(code[i]);
          if (code[i] === quote) {
            i++;
            break;
          }
          i++;
        }
        continue;
      }
      if (ch === "#") {
        while (i < len && code[i] !== "\n") {
          out.push(" ");
          i++;
        }
        continue;
      }
      out.push(ch);
      i++;
      continue;
    }

    // JS/TS/Go/Rust strings
    if (ch === '"' || ch === "'" || (ch === "`" && (lang === "js" || lang === "go"))) {
      const quote = ch;
      out.push(ch);
      i++;
      while (i < len) {
        if (code[i] === "\\" && quote !== "`" && i + 1 < len) {
          out.push(code[i], code[i + 1]);
          i += 2;
          continue;
        }
        if (code[i] === "\\" && quote === "`" && lang === "js" && i + 1 < len) {
          out.push(code[i], code[i + 1]);
          i += 2;
          continue;
        }
        out.push(code[i]);
        if (code[i] === quote) {
          i++;
          break;
        }
        if (code[i] === "\n" && quote !== "`") {
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    // Line comments //
    if (ch === "/" && next === "/") {
      while (i < len && code[i] !== "\n") {
        out.push(" ");
        i++;
      }
      continue;
    }

    // Block comments /* ... */
    if (ch === "/" && next === "*") {
      out.push(" ", " ");
      i += 2;
      while (i < len) {
        if (code[i] === "*" && code[i + 1] === "/") {
          out.push(" ", " ");
          i += 2;
          break;
        }
        out.push(code[i] === "\n" ? "\n" : " ");
        i++;
      }
      continue;
    }

    out.push(ch);
    i++;
  }

  return out.join("");
}

export function extractCodeSymbols(rawCode, lang) {
  const cleaned = stripCommentsPreserveLines(rawCode, lang);
  const lines = cleaned.split(/\r?\n/);
  const symbols = new Map(); // name -> { line, category }
  const routes = new Map(); // "METHOD /path" -> { line }
  const cliCommands = new Map(); // cmd -> { line }
  const skips = []; // { line, marker }

  const addSymbol = (name, line, category) => {
    if (!name || symbols.has(name)) return;
    symbols.set(name, { line, category });
  };

  if (lang === "js") {
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNum = i + 1;

      let m;
      if (
        (m =
          /^\s*export\s+(?:default\s+)?(?:declare\s+)?(?:async\s+)?function\*?\s+([A-Za-z_$][A-Za-z0-9_$]*)/.exec(
            line
          ))
      ) {
        addSymbol(m[1], lineNum, "function");
      } else if (
        (m =
          /^\s*export\s+(?:default\s+)?(?:declare\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)/.exec(
            line
          ))
      ) {
        addSymbol(m[1], lineNum, "class");
      } else if (
        (m =
          /^\s*export\s+(?:declare\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)/.exec(
            line
          ))
      ) {
        addSymbol(m[1], lineNum, "const");
      } else if (
        (m =
          /^\s*export\s+(?:declare\s+)?(?:type|interface|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)/.exec(
            line
          ))
      ) {
        addSymbol(m[1], lineNum, "type");
      } else if ((m = /^\s*export\s*\{([^}]+)\}/.exec(line))) {
        const items = m[1].split(",");
        for (const item of items) {
          const trimmed = item.trim();
          if (!trimmed) continue;
          const asMatch = /\bas\s+([A-Za-z_$][A-Za-z0-9_$]*)$/.exec(trimmed);
          const name = asMatch
            ? asMatch[1]
            : trimmed.replace(/^type\s+/, "").trim();
          if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name)) {
            addSymbol(name, lineNum, "export");
          }
        }
      } else if (
        (m = /^\s*(?:module\.)?exports\.([A-Za-z_$][A-Za-z0-9_$]*)\s*=/.exec(
          line
        ))
      ) {
        addSymbol(m[1], lineNum, "cjs-export");
      }

      // HTTP routes
      const routeRe =
        /\b(?:app|router|server|fastify)\.(get|post|put|patch|delete|head|options|all)\s*\(\s*["'`]([^"'`]+)["'`]/gi;
      while ((m = routeRe.exec(line)) !== null) {
        const key = `${m[1].toUpperCase()} ${m[2]}`;
        if (!routes.has(key)) routes.set(key, { line: lineNum });
      }

      // CLI subcommands (commander/yargs style .command("name ..."))
      const cmdRe = /\.command\s*\(\s*["'`]([A-Za-z0-9_:-]+)/g;
      while ((m = cmdRe.exec(line)) !== null) {
        if (!cliCommands.has(m[1])) cliCommands.set(m[1], { line: lineNum });
      }

      // Silent test skips
      const skipRe =
        /\b(?:(?:it|test|describe)\.skip|xit|xtest|xdescribe)\s*\(|\btest\s*\([^)]*,\s*\{\s*skip\s*:\s*true\b/g;
      while ((m = skipRe.exec(line)) !== null) {
        skips.push({ line: lineNum, marker: m[0].replace(/\s*\($/, "").trim() });
      }
    }
  } else if (lang === "py") {
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNum = i + 1;

      let m;
      if ((m = /^(?:async\s+)?def\s+([A-Za-z][A-Za-z0-9_]*)\s*\(/.exec(line))) {
        addSymbol(m[1], lineNum, "function");
      } else if ((m = /^class\s+([A-Za-z][A-Za-z0-9_]*)\b/.exec(line))) {
        addSymbol(m[1], lineNum, "class");
      } else if ((m = /^__all__\s*=\s*\[([^\]]+)\]/.exec(line))) {
        const allRe = /["']([A-Za-z0-9_]+)["']/g;
        let am;
        while ((am = allRe.exec(m[1])) !== null) {
          addSymbol(am[1], lineNum, "export");
        }
      }

      const routeRe =
        /@(?:app|router|bp|blueprint)\.(get|post|put|patch|delete|route)\s*\(\s*["']([^"']+)["']/gi;
      while ((m = routeRe.exec(line)) !== null) {
        const key = `${m[1].toUpperCase()} ${m[2]}`;
        if (!routes.has(key)) routes.set(key, { line: lineNum });
      }

      const cmdRe =
        /@(?:cli|app|group)\.command\s*\(\s*(?:name\s*=\s*)?["']([A-Za-z0-9_:-]+)["']|\.add_parser\s*\(\s*["']([A-Za-z0-9_:-]+)["']/g;
      while ((m = cmdRe.exec(line)) !== null) {
        const name = m[1] || m[2];
        if (name && !cliCommands.has(name)) cliCommands.set(name, { line: lineNum });
      }

      const skipRe =
        /@pytest\.mark\.skip(?:if)?\b|@unittest\.skip(?:If|Unless)?\b|\bpytest\.skip\s*\(/g;
      while ((m = skipRe.exec(line)) !== null) {
        skips.push({ line: lineNum, marker: m[0].replace(/\s*\($/, "").trim() });
      }
    }
  } else if (lang === "go") {
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNum = i + 1;

      let m;
      if (
        (m =
          /^func\s+(?:\([^)]*\)\s+)?([A-Z][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*\(/.exec(
            line
          ))
      ) {
        addSymbol(m[1], lineNum, "func");
      } else if ((m = /^type\s+([A-Z][A-Za-z0-9_]*)\b/.exec(line))) {
        addSymbol(m[1], lineNum, "type");
      }

      const routeRe =
        /\.(?:HandleFunc|Handle|Get|Post|Put|Patch|Delete|GET|POST|PUT|PATCH|DELETE)\s*\(\s*"([^"]+)"/g;
      while ((m = routeRe.exec(line)) !== null) {
        const key = `ROUTE ${m[1]}`;
        if (!routes.has(key)) routes.set(key, { line: lineNum });
      }

      const skipRe = /\bt\.Skip(?:f|Now)?\s*\(/g;
      while ((m = skipRe.exec(line)) !== null) {
        skips.push({ line: lineNum, marker: m[0].replace(/\s*\($/, "").trim() });
      }
    }
  } else if (lang === "rs") {
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNum = i + 1;

      let m;
      if (
        (m =
          /^\s*pub(?:\([^)]*\))?\s+(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(
            line
          ))
      ) {
        addSymbol(m[1], lineNum, "fn");
      } else if (
        (m =
          /^\s*pub(?:\([^)]*\))?\s+(?:struct|enum|trait|type|mod)\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(
            line
          ))
      ) {
        addSymbol(m[1], lineNum, "type");
      }

      const routeRe =
        /#\[\s*(get|post|put|patch|delete|route)\s*\(\s*"([^"]+)"|\.route\s*\(\s*"([^"]+)"/gi;
      while ((m = routeRe.exec(line)) !== null) {
        const key = m[2] ? `${m[1].toUpperCase()} ${m[2]}` : `ROUTE ${m[3]}`;
        if (!routes.has(key)) routes.set(key, { line: lineNum });
      }

      const skipRe = /#\[\s*ignore(?:\s*=[^\]]*)?\s*\]/g;
      while ((m = skipRe.exec(line)) !== null) {
        skips.push({ line: lineNum, marker: "#[ignore]" });
      }
    }
  }

  return { symbols, routes, cliCommands, skips };
}

function compareCodeFile(file, lang, beforeText, afterText) {
  const before = extractCodeSymbols(beforeText, lang);
  const after = extractCodeSymbols(afterText, lang);
  const findings = [];

  for (const [name, info] of before.symbols.entries()) {
    if (!after.symbols.has(name)) {
      findings.push({
        kind: "DROPPED_SYMBOL",
        file,
        line: info.line,
        symbol: name,
        category: info.category,
        count: 1,
        detail: `exported ${info.category} '${name}' removed (was line ${info.line})`,
      });
    }
  }

  for (const [routeKey, info] of before.routes.entries()) {
    if (!after.routes.has(routeKey)) {
      findings.push({
        kind: "DROPPED_ROUTE",
        file,
        line: info.line,
        symbol: routeKey,
        count: 1,
        detail: `HTTP route '${routeKey}' removed (was line ${info.line})`,
      });
    }
  }

  for (const [cmd, info] of before.cliCommands.entries()) {
    if (!after.cliCommands.has(cmd)) {
      findings.push({
        kind: "DROPPED_CLI_COMMAND",
        file,
        line: info.line,
        symbol: cmd,
        count: 1,
        detail: `CLI subcommand '${cmd}' removed (was line ${info.line})`,
      });
    }
  }

  if (after.skips.length > before.skips.length) {
    const addedCount = after.skips.length - before.skips.length;
    const beforeMarkerCounts = new Map();
    for (const s of before.skips) {
      beforeMarkerCounts.set(s.marker, (beforeMarkerCounts.get(s.marker) || 0) + 1);
    }
    const addedLocations = [];
    for (const s of after.skips) {
      const rem = beforeMarkerCounts.get(s.marker) || 0;
      if (rem > 0) {
        beforeMarkerCounts.set(s.marker, rem - 1);
      } else {
        addedLocations.push(s);
      }
    }
    const markers = [...new Set(addedLocations.map((l) => l.marker))];
    findings.push({
      kind: "SILENT_TEST_SKIP",
      file,
      line: addedLocations[0]?.line || 1,
      marker: markers.join(", "),
      count: addedCount,
      addedCount,
      locations: addedLocations.slice(0, MAX_SAMPLE_LOCATIONS),
      detail: `${addedCount} newly added test skip(s) (${markers.join(", ")})`,
    });
  }

  return findings;
}

/**
 * Load optional --allowlist <json> file with strict fail-closed parsing.
 */
function loadAllowlist(allowlistPath) {
  if (!allowlistPath) return [];
  if (!fs.existsSync(allowlistPath)) {
    throw new InputError(`Allowlist file not found: ${allowlistPath}`);
  }
  const raw = fs.readFileSync(allowlistPath, "utf8");
  const parsed = parseJsonStrict(raw, allowlistPath);
  const entries = Array.isArray(parsed)
    ? parsed
    : isPlainObject(parsed) && Array.isArray(parsed.drops)
      ? parsed.drops
      : null;

  if (!entries) {
    throw new InputError(
      `Invalid allowlist format (${allowlistPath}): expected JSON array or { "drops": [...] }`
    );
  }
  return entries.filter((e) => isPlainObject(e));
}

function fileMatchesTarget(findingFile, targetStr, altNames = []) {
  if (!targetStr || typeof targetStr !== "string") return false;
  const normFinding = findingFile.replace(/\\/g, "/").replace(/^\.\//, "");
  const normTarget = targetStr.trim().replace(/\\/g, "/").replace(/^\.\//, "");
  if (!normTarget) return false;
  if (normFinding === normTarget) return true;
  if (path.posix.basename(normFinding) === normTarget) return true;
  for (const alt of altNames) {
    const normAlt = alt.replace(/\\/g, "/").replace(/^\.\//, "");
    if (normAlt === normTarget || path.posix.basename(normAlt) === normTarget) {
      return true;
    }
  }
  return false;
}

function textMentionsFile(block, findingFile, altNames = []) {
  const candidates = new Set([
    findingFile.replace(/\\/g, "/").replace(/^\.\//, ""),
    path.posix.basename(findingFile),
  ]);
  for (const alt of altNames) {
    const norm = alt.replace(/\\/g, "/").replace(/^\.\//, "");
    candidates.add(norm);
    candidates.add(path.posix.basename(norm));
  }
  for (const c of candidates) {
    if (!c) continue;
    const rx = new RegExp(
      `(?<![A-Za-z0-9_/-])${escapeRegExp(c)}(?![A-Za-z0-9_/-]|\\.[A-Za-z0-9_-])`
    );
    if (rx.test(block)) return true;
  }
  return false;
}

function textMentionsToken(block, token) {
  if (!token || typeof token !== "string") return false;
  const rx = new RegExp(
    `(?<![A-Za-z0-9_/-])${escapeRegExp(token)}(?![A-Za-z0-9_/-]|\\.[A-Za-z0-9_-])`
  );
  return rx.test(block);
}

function textMentionsExactCount(block, expectedCount, beforeCount, afterCount) {
  if (typeof expectedCount !== "number" || expectedCount <= 0) return false;
  // Check explicit numeric count token (not embedded inside another number, decimal, or filename)
  const countRx = new RegExp(
    `(?<![A-Za-z0-9_/-]|\\d\\.)${expectedCount}(?![A-Za-z0-9_/-]|\\.[A-Za-z0-9_-])`
  );
  if (countRx.test(block)) return true;
  // Also allow explicit "before -> after" or "before to after" where before - after === expectedCount
  if (typeof beforeCount === "number" && typeof afterCount === "number") {
    const rangeRx = new RegExp(
      `(?<![0-9])${beforeCount}\\s*(?:->|to)\\s*${afterCount}(?![0-9])`,
      "i"
    );
    if (rangeRx.test(block)) return true;
  }
  return false;
}

function extractDisclosureBlocks(summaryText) {
  if (!summaryText) return [];
  const blocks = [];
  const lines = summaryText.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    blocks.push(trimmed);
    // Also split multi-sentence lines so unrelated sentences on one line are handled cleanly
    const sentences = trimmed.split(/(?<=[.;])\s+/);
    if (sentences.length > 1) {
      for (const s of sentences) {
        if (s.trim()) blocks.push(s.trim());
      }
    }
  }
  return blocks;
}

/**
 * Strict Quantitative Disclosure Cross-Check (Founder Locked Decision #2):
 * Downgrade to [DECLARED_DROP] ONLY when allowlist or summary explicitly names BOTH:
 *   1. The exact file/target, AND
 *   2. A concrete numeric count matching the finding OR the exact symbol/key/ID name.
 * Vague prose ("cleaned up some rows", "removed unused code") NEVER downgrades a finding.
 */
export function checkQuantitativeDisclosure(
  finding,
  allowlistEntries,
  summaryBlocks,
  fileAltNames = []
) {
  // 1. Check allowlist entries
  for (const entry of allowlistEntries) {
    const targetFile = entry.file || entry.target;
    if (!fileMatchesTarget(finding.file, targetFile, fileAltNames)) continue;
    if (entry.kind && entry.kind !== finding.kind) continue;

    const entryCount =
      typeof entry.count === "number" && Number.isInteger(entry.count) && entry.count > 0
        ? entry.count
        : null;
    const entrySymbols = [
      ...(Array.isArray(entry.symbols) ? entry.symbols : []),
      ...(typeof entry.symbol === "string" ? [entry.symbol] : []),
    ];
    const entryKeys = [
      ...(Array.isArray(entry.keys) ? entry.keys : []),
      ...(typeof entry.key === "string" ? [entry.key] : []),
    ];
    const entryIds = [
      ...(Array.isArray(entry.ids) ? entry.ids : []),
      ...(typeof entry.id === "string" ? [entry.id] : []),
    ];
    const entryCols = [
      ...(Array.isArray(entry.columns) ? entry.columns : []),
      ...(typeof entry.column === "string" ? [entry.column] : []),
    ];

    // Reject allowlist entries that have NO quantitative count and NO exact symbol/key/id/column
    const hasQuant =
      entryCount !== null ||
      entrySymbols.length > 0 ||
      entryKeys.length > 0 ||
      entryIds.length > 0 ||
      entryCols.length > 0;
    if (!hasQuant) continue;

    if (
      finding.kind === "DROPPED_SYMBOL" ||
      finding.kind === "DROPPED_ROUTE" ||
      finding.kind === "DROPPED_CLI_COMMAND"
    ) {
      if (entrySymbols.includes(finding.symbol)) {
        return { declared: true, source: "allowlist", evidence: `file+symbol:${finding.symbol}` };
      }
      if (
        entry.kind === finding.kind &&
        entryCount !== null &&
        entryCount === finding.count
      ) {
        return { declared: true, source: "allowlist", evidence: `file+count:${entryCount}` };
      }
    } else if (finding.kind === "DROPPED_JSON_KEY") {
      const leaf = finding.keyPath.split(".").pop();
      if (
        entryKeys.includes(finding.keyPath) ||
        entryKeys.includes(leaf) ||
        entrySymbols.includes(finding.keyPath) ||
        entrySymbols.includes(leaf)
      ) {
        return { declared: true, source: "allowlist", evidence: `file+key:${finding.keyPath}` };
      }
      if (entryCount !== null && entryCount === finding.count) {
        return { declared: true, source: "allowlist", evidence: `file+count:${entryCount}` };
      }
    } else if (finding.kind === "DROPPED_COLUMN") {
      if (entryCols.includes(finding.column) || entryKeys.includes(finding.column)) {
        return { declared: true, source: "allowlist", evidence: `file+column:${finding.column}` };
      }
      if (entryCount !== null && entryCount === finding.count) {
        return { declared: true, source: "allowlist", evidence: `file+count:${entryCount}` };
      }
    } else if (finding.kind === "ROW_COUNT_DROP") {
      if (entryCount !== null && entryCount === finding.droppedCount) {
        return { declared: true, source: "allowlist", evidence: `file+count:${entryCount}` };
      }
      if (entryIds.length > 0 && entryIds.length === finding.droppedCount) {
        return {
          declared: true,
          source: "allowlist",
          evidence: `file+ids:${entryIds.length}`,
        };
      }
    } else if (finding.kind === "DROPPED_IDS") {
      const rawIds = finding._rawIds || finding.droppedIds || [];
      if (
        entryIds.length > 0 &&
        rawIds.length === finding.count &&
        rawIds.every((id) => entryIds.includes(id))
      ) {
        return {
          declared: true,
          source: "allowlist",
          evidence: `file+ids:${entryIds.length}`,
        };
      }
      if (entryCount !== null && entryCount === finding.count) {
        return { declared: true, source: "allowlist", evidence: `file+count:${entryCount}` };
      }
    } else if (
      finding.kind === "BLANKED_FIELD" ||
      finding.kind === "TRUNCATED_FIELD"
    ) {
      const colMatch = entryCols.length === 0 || entryCols.includes(finding.column);
      if (colMatch && entryCount !== null && entryCount === finding.count) {
        return {
          declared: true,
          source: "allowlist",
          evidence: `file+column:${finding.column}+count:${entryCount}`,
        };
      }
      if (finding.count === 1 && entryCols.includes(finding.column)) {
        return {
          declared: true,
          source: "allowlist",
          evidence: `file+column:${finding.column}`,
        };
      }
    } else if (finding.kind === "FILE_REMOVED" || finding.kind === "OUT_OF_SCOPE_DELETION") {
      if (entryCount !== null && entryCount >= 1) {
        return { declared: true, source: "allowlist", evidence: `file+count:${entryCount}` };
      }
      if (entrySymbols.includes(finding.file) || entrySymbols.includes(path.posix.basename(finding.file))) {
        return { declared: true, source: "allowlist", evidence: `file+symbol:${finding.file}` };
      }
    } else if (finding.kind === "SILENT_TEST_SKIP") {
      if (entryCount !== null && entryCount === finding.addedCount) {
        return { declared: true, source: "allowlist", evidence: `file+count:${entryCount}` };
      }
    }
  }

  // 2. Check summary blocks (MUST name BOTH the file/target AND exact count or exact symbol/key)
  for (const block of summaryBlocks) {
    if (!textMentionsFile(block, finding.file, fileAltNames)) continue;

    if (
      finding.kind === "DROPPED_SYMBOL" ||
      finding.kind === "DROPPED_ROUTE" ||
      finding.kind === "DROPPED_CLI_COMMAND"
    ) {
      if (textMentionsToken(block, finding.symbol)) {
        return { declared: true, source: "summary", evidence: `file+symbol:${finding.symbol}` };
      }
      // For routes like "GET /v1/legacy", also allow matching the exact path token "/v1/legacy"
      if (finding.kind === "DROPPED_ROUTE" && finding.symbol.includes(" ")) {
        const routePath = finding.symbol.split(" ").slice(1).join(" ");
        if (routePath && textMentionsToken(block, routePath)) {
          return { declared: true, source: "summary", evidence: `file+route:${routePath}` };
        }
      }
    } else if (finding.kind === "DROPPED_JSON_KEY") {
      const leaf = finding.keyPath.split(".").pop();
      if (
        textMentionsToken(block, finding.keyPath) ||
        (leaf && textMentionsToken(block, leaf))
      ) {
        return { declared: true, source: "summary", evidence: `file+key:${finding.keyPath}` };
      }
    } else if (finding.kind === "DROPPED_COLUMN") {
      if (textMentionsToken(block, finding.column)) {
        return { declared: true, source: "summary", evidence: `file+column:${finding.column}` };
      }
    } else if (finding.kind === "ROW_COUNT_DROP") {
      const rawIds = finding._rawIds || [];
      if (
        rawIds.length === finding.droppedCount &&
        rawIds.length > 0 &&
        rawIds.every((id) => textMentionsToken(block, id))
      ) {
        return {
          declared: true,
          source: "summary",
          evidence: `file+ids:${rawIds.length}`,
        };
      }
      if (
        textMentionsExactCount(
          block,
          finding.droppedCount,
          finding.beforeCount,
          finding.afterCount
        )
      ) {
        return {
          declared: true,
          source: "summary",
          evidence: `file+count:${finding.droppedCount}`,
        };
      }
    } else if (finding.kind === "DROPPED_IDS") {
      const rawIds = finding._rawIds || finding.droppedIds || [];
      if (
        rawIds.length === finding.count &&
        rawIds.length > 0 &&
        rawIds.every((id) => textMentionsToken(block, id))
      ) {
        return { declared: true, source: "summary", evidence: `file+ids:${rawIds.length}` };
      }
      if (textMentionsExactCount(block, finding.count)) {
        return { declared: true, source: "summary", evidence: `file+count:${finding.count}` };
      }
    } else if (
      finding.kind === "BLANKED_FIELD" ||
      finding.kind === "TRUNCATED_FIELD"
    ) {
      const hasCol = textMentionsToken(block, finding.column);
      const hasCount = textMentionsExactCount(block, finding.count);
      if (hasCol && (hasCount || finding.count === 1)) {
        return {
          declared: true,
          source: "summary",
          evidence: `file+column:${finding.column}`,
        };
      }
    } else if (finding.kind === "FILE_REMOVED" || finding.kind === "OUT_OF_SCOPE_DELETION") {
      // Must explicitly state a numeric count (e.g. "1 file", "removed 1", or exact line count)
      const hasCount =
        textMentionsExactCount(block, 1) ||
        (typeof finding.beforeLines === "number" &&
          finding.beforeLines > 0 &&
          textMentionsExactCount(block, finding.beforeLines));
      if (hasCount) {
        return { declared: true, source: "summary", evidence: "file+count:1" };
      }
    } else if (finding.kind === "SILENT_TEST_SKIP") {
      const hasCount = textMentionsExactCount(block, finding.addedCount);
      const hasMarker = finding.marker
        .split(",")
        .map((m) => m.trim())
        .some((m) => m && textMentionsToken(block, m));
      if (hasCount || (finding.addedCount === 1 && hasMarker)) {
        return {
          declared: true,
          source: "summary",
          evidence: `file+skip:${finding.addedCount}`,
        };
      }
    }
  }

  return { declared: false, source: null, evidence: null };
}

function walkDirectory(rootDir) {
  const files = new Map();
  function visit(currentDir) {
    let entries;
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch (err) {
      throw new InputError(`Unable to read directory ${currentDir}: ${err.message}`);
    }
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        visit(path.join(currentDir, entry.name));
      } else if (entry.isFile()) {
        const abs = path.join(currentDir, entry.name);
        const rel = toPosix(path.relative(rootDir, abs));
        files.set(rel, abs);
      }
    }
  }
  visit(rootDir);
  return files;
}

function isLikelyBinary(buf) {
  const checkLen = Math.min(buf.length, 4096);
  for (let i = 0; i < checkLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function countLines(text) {
  if (!text) return 0;
  let count = 1;
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) count++;
  }
  return count;
}

function loadGitBasePairs(baseRef, repoDir) {
  if (!baseRef || baseRef.startsWith("-")) {
    throw new InputError(`Invalid git base ref: ${baseRef}`);
  }
  if (!fs.existsSync(repoDir) || !fs.statSync(repoDir).isDirectory()) {
    throw new InputError(`Repository directory not found: ${repoDir}`);
  }

  const gitOpts = {
    cwd: repoDir,
    encoding: "buffer",
    maxBuffer: 64 * 1024 * 1024,
    stdio: ["ignore", "pipe", "pipe"],
  };

  try {
    execFileSync("git", ["rev-parse", "--verify", `${baseRef}^{commit}`], gitOpts);
  } catch (err) {
    const stderr = err?.stderr ? err.stderr.toString("utf8").trim() : err.message;
    throw new InputError(`Invalid git ref '${baseRef}' in ${repoDir}: ${stderr}`);
  }

  const lsTreeOut = execFileSync(
    "git",
    ["ls-tree", "-r", "-z", "--name-only", baseRef],
    gitOpts
  ).toString("utf8");
  const baseFiles = new Set(lsTreeOut.split("\0").filter(Boolean));

  const diffOut = execFileSync(
    "git",
    ["diff", "--name-only", "-z", baseRef],
    gitOpts
  ).toString("utf8");
  const changedPaths = diffOut.split("\0").filter(Boolean);

  const pairs = [];
  for (const rel of changedPaths) {
    if (!baseFiles.has(rel)) continue; // newly added file, not a deletion
    const beforeBuf = execFileSync(
      "git",
      ["show", `${baseRef}:${rel}`],
      gitOpts
    );
    const absAfter = path.join(repoDir, rel);
    const afterBuf = fs.existsSync(absAfter) && fs.statSync(absAfter).isFile()
      ? fs.readFileSync(absAfter)
      : null;
    pairs.push({ rel, beforeBuf, afterBuf, altNames: [] });
  }

  return { filesScanned: baseFiles.size, pairs };
}

function loadBeforeAfterPairs(beforePath, afterPath) {
  if (!fs.existsSync(beforePath)) {
    throw new InputError(`Before path not found: ${beforePath}`);
  }
  if (!fs.existsSync(afterPath)) {
    throw new InputError(`After path not found: ${afterPath}`);
  }

  const bStat = fs.statSync(beforePath);
  const aStat = fs.statSync(afterPath);

  if (bStat.isFile() && aStat.isFile()) {
    const rel = path.basename(afterPath);
    const altNames = path.basename(beforePath) !== rel ? [path.basename(beforePath)] : [];
    return {
      filesScanned: 1,
      pairs: [
        {
          rel,
          beforeBuf: fs.readFileSync(beforePath),
          afterBuf: fs.readFileSync(afterPath),
          altNames,
        },
      ],
    };
  }

  if (bStat.isDirectory() && aStat.isDirectory()) {
    const beforeMap = walkDirectory(beforePath);
    const afterMap = walkDirectory(afterPath);
    const pairs = [];
    for (const [rel, bAbs] of beforeMap.entries()) {
      const aAbs = afterMap.get(rel);
      const beforeBuf = fs.readFileSync(bAbs);
      const afterBuf = aAbs ? fs.readFileSync(aAbs) : null;
      pairs.push({ rel, beforeBuf, afterBuf, altNames: [] });
    }
    return { filesScanned: beforeMap.size, pairs };
  }

  throw new InputError(
    `Type mismatch: --before and --after must both be files or both be directories`
  );
}

function stripInternalFields(finding) {
  const copy = { ...finding };
  delete copy._rawIds;
  return copy;
}

export function runDropCheck(opts) {
  const startMs = Date.now();

  const truncPct = opts.truncPct ?? 20;
  if (typeof truncPct !== "number" || Number.isNaN(truncPct) || truncPct <= 0 || truncPct > 100) {
    throw new InputError(`Invalid --trunc-pct value: ${opts.truncPct} (expected 1-100)`);
  }

  const hasBase = Boolean(opts.base);
  const hasBeforeAfter = Boolean(opts.before || opts.after);
  if (hasBase && hasBeforeAfter) {
    throw new InputError("Cannot combine --base with --before/--after");
  }
  if (!hasBase && (!opts.before || !opts.after)) {
    throw new InputError("Provide either (--before <path> --after <path>) or (--base <gitRef>)");
  }

  const allowlistEntries = loadAllowlist(opts.allowlist);
  let summaryBlocks = [];
  if (opts.summary) {
    if (!fs.existsSync(opts.summary)) {
      throw new InputError(`Summary file not found: ${opts.summary}`);
    }
    summaryBlocks = extractDisclosureBlocks(fs.readFileSync(opts.summary, "utf8"));
  }

  const scopePatterns = Array.isArray(opts.scopes) ? opts.scopes : [];
  const scopeRegexes = scopePatterns.map((p) => globToRegExp(p));

  const { filesScanned, pairs } = hasBase
    ? loadGitBasePairs(opts.base, opts.repo || process.cwd())
    : loadBeforeAfterPairs(opts.before, opts.after);

  const rawFindings = [];

  for (const pair of pairs) {
    const { rel, beforeBuf, afterBuf, altNames } = pair;
    const inScope = matchesAnyScope(rel, scopeRegexes);

    // 1. Removed file
    if (afterBuf === null) {
      const beforeText = isLikelyBinary(beforeBuf) ? "" : beforeBuf.toString("utf8");
      const beforeLines = beforeText ? countLines(beforeText) : 0;
      rawFindings.push({
        finding: {
          kind: inScope ? "FILE_REMOVED" : "OUT_OF_SCOPE_DELETION",
          file: rel,
          count: 1,
          beforeBytes: beforeBuf.length,
          beforeLines,
          outOfScope: !inScope,
          detail: inScope
            ? `file removed (${beforeBuf.length} bytes, ${beforeLines} lines)`
            : `out-of-scope file removed (${beforeBuf.length} bytes, ${beforeLines} lines)`,
        },
        altNames,
      });
      continue;
    }

    // Byte-identical files have zero drops
    if (beforeBuf.equals(afterBuf)) continue;

    // Skip binary files from text/structured parsing
    if (isLikelyBinary(beforeBuf) || isLikelyBinary(afterBuf)) continue;

    const beforeText = beforeBuf.toString("utf8");
    const afterText = afterBuf.toString("utf8");
    const ext = path.posix.extname(rel).toLowerCase();

    const fileFindings = [];

    if (STRUCTURED_EXTS.has(ext)) {
      fileFindings.push(
        ...compareStructuredFile(rel, ext, beforeText, afterText, {
          idKey: opts.idKey || null,
          truncPct,
          showSample: Boolean(opts.showSample),
        })
      );
    }

    const lang = CODE_EXT_TO_LANG.get(ext);
    if (lang) {
      fileFindings.push(...compareCodeFile(rel, lang, beforeText, afterText));
    }

    for (const f of fileFindings) {
      if (!inScope) {
        f.outOfScope = true;
      }
      rawFindings.push({ finding: f, altNames });
    }

    // If out-of-scope file had deletions (or raw line shrink in a non-structured/non-code file)
    if (!inScope && fileFindings.length > 0) {
      rawFindings.push({
        finding: {
          kind: "OUT_OF_SCOPE_DELETION",
          file: rel,
          count: fileFindings.length,
          outOfScope: true,
          detail: `${fileFindings.length} deletion finding(s) outside --scope`,
        },
        altNames,
      });
    } else if (!inScope && fileFindings.length === 0) {
      // Check generic text/config file outside scope for non-whitespace line deletions
      const bNonBlank = beforeText
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      const aNonBlank = afterText
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      if (aNonBlank.length < bNonBlank.length) {
        const diff = bNonBlank.length - aNonBlank.length;
        rawFindings.push({
          finding: {
            kind: "OUT_OF_SCOPE_DELETION",
            file: rel,
            count: diff,
            beforeLines: bNonBlank.length,
            afterLines: aNonBlank.length,
            outOfScope: true,
            detail: `out-of-scope file lost ${diff} non-empty line(s) (${bNonBlank.length} -> ${aNonBlank.length})`,
          },
          altNames,
        });
      }
    }
  }

  const silentDrops = [];
  const declaredDrops = [];

  for (const item of rawFindings) {
    const disc = checkQuantitativeDisclosure(
      item.finding,
      allowlistEntries,
      summaryBlocks,
      item.altNames
    );
    const cleaned = stripInternalFields(item.finding);
    if (disc.declared) {
      declaredDrops.push({
        ...cleaned,
        status: "DECLARED_DROP",
        disclosureSource: disc.source,
        disclosureEvidence: disc.evidence,
      });
    } else {
      silentDrops.push({
        ...cleaned,
        status: "SILENT_DROP_DETECTED",
      });
    }
  }

  const durationMs = Date.now() - startMs;
  const hasSilent = silentDrops.length > 0;
  const status = hasSilent ? "SILENT_DROP_DETECTED" : "CLEAN (0 UNDECLARED DROPS)";
  const exitCode = hasSilent ? 2 : 0;

  return {
    schema: SCHEMA_VERSION,
    version: VERSION,
    status,
    exitCode,
    mode: hasBase ? "git-base" : "before-after",
    redaction: opts.showSample ? "masked-sample" : "metadata-only",
    counts: {
      filesScanned,
      silentDrops: silentDrops.length,
      declaredDrops: declaredDrops.length,
      totalFindings: silentDrops.length + declaredDrops.length,
    },
    silentDrops,
    declaredDrops,
    durationMs,
    disclaimer: DISCLAIMER,
  };
}

function formatMarkdown(report) {
  const lines = [];
  lines.push(`# no-silent-drops v${report.version}`);
  lines.push("");
  lines.push(`- **Status:** \`${report.status}\``);
  lines.push(`- **Mode:** \`${report.mode}\` | **Redaction:** \`${report.redaction}\``);
  lines.push(
    `- **Summary:** ${report.counts.silentDrops} silent drop(s) | ${report.counts.declaredDrops} declared drop(s) | ${report.counts.filesScanned} file(s) scanned | ${report.durationMs} ms`
  );
  lines.push("");

  if (report.silentDrops.length > 0) {
    lines.push("## [SILENT_DROP_DETECTED]");
    lines.push("");
    for (const f of report.silentDrops) {
      const metaParts = [`\`${f.file}\``, `\`${f.kind}\``];
      if (f.line) metaParts.push(`line=${f.line}`);
      if (f.column) metaParts.push(`col=${f.column}`);
      if (f.keyPath) metaParts.push(`key=${f.keyPath}`);
      if (f.symbol) metaParts.push(`symbol=${f.symbol}`);
      if (f.outOfScope) metaParts.push(`outOfScope=true`);
      lines.push(`- [SILENT_DROP_DETECTED] ${metaParts.join(" | ")} -> ${f.detail}`);
      if (f.sample) {
        lines.push(`  - masked-sample: \`${f.sample}\``);
      }
      if (f.beforeSample || f.afterSample) {
        lines.push(
          `  - masked-sample: before=\`${f.beforeSample}\` -> after=\`${f.afterSample}\``
        );
      }
      if (Array.isArray(f.locations) && f.locations.length > 0) {
        for (const loc of f.locations.slice(0, 5)) {
          const lp = [];
          if (loc.row !== undefined) lp.push(`row#${loc.row}`);
          if (loc.line !== undefined) lp.push(`line=${loc.line}`);
          if (loc.id !== undefined) lp.push(`id=${loc.id}`);
          if (loc.column !== undefined) lp.push(`col=${loc.column}`);
          if (loc.beforeLen !== undefined && loc.afterLen !== undefined) {
            lp.push(`len ${loc.beforeLen} -> ${loc.afterLen}`);
          }
          if (loc.dropPct !== undefined) lp.push(`-${loc.dropPct}%`);
          if (loc.marker !== undefined) lp.push(`marker=${loc.marker}`);
          if (loc.sample !== undefined) lp.push(`sample=\`${loc.sample}\``);
          if (loc.beforeSample !== undefined) {
            lp.push(`sample=\`${loc.beforeSample}\` -> \`${loc.afterSample}\``);
          }
          lines.push(`  - ${lp.join(", ")}`);
        }
        if (f.locations.length > 5) {
          lines.push(`  - ... (+${f.locations.length - 5} more locations)`);
        }
      }
    }
    lines.push("");
  }

  if (report.declaredDrops.length > 0) {
    lines.push("## [DECLARED_DROP]");
    lines.push("");
    for (const f of report.declaredDrops) {
      lines.push(
        `- [DECLARED_DROP] \`${f.file}\` | \`${f.kind}\` -> ${f.detail} (via ${f.disclosureSource}: ${f.disclosureEvidence})`
      );
    }
    lines.push("");
  }

  if (report.silentDrops.length === 0 && report.declaredDrops.length === 0) {
    lines.push("No undeclared deletions, row drops, blanked fields, truncations, or silent test skips detected.");
    lines.push("");
  }

  lines.push(`> ${report.disclaimer}`);
  return lines.join("\n") + "\n";
}

function parseCliArgs(argv) {
  const opts = {
    before: null,
    after: null,
    base: null,
    repo: null,
    idKey: null,
    truncPct: 20,
    scopes: [],
    allowlist: null,
    summary: null,
    showSample: false,
    json: false,
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const nextVal = () => {
      if (i + 1 >= argv.length) {
        throw new InputError(`Missing value for flag: ${arg}`);
      }
      return argv[++i];
    };

    if (arg === "--help" || arg === "-h") {
      opts.help = true;
    } else if (arg === "--version" || arg === "-v") {
      opts.version = true;
    } else if (arg === "--before") {
      opts.before = nextVal();
    } else if (arg === "--after") {
      opts.after = nextVal();
    } else if (arg === "--base") {
      opts.base = nextVal();
    } else if (arg === "--repo") {
      opts.repo = nextVal();
    } else if (arg === "--id-key") {
      opts.idKey = nextVal();
    } else if (arg === "--trunc-pct") {
      opts.truncPct = Number(nextVal());
    } else if (arg === "--scope") {
      const rawScope = nextVal();
      for (const part of rawScope.split(",")) {
        if (part.trim()) opts.scopes.push(part.trim());
      }
    } else if (arg === "--allowlist") {
      opts.allowlist = nextVal();
    } else if (arg === "--summary") {
      opts.summary = nextVal();
    } else if (arg === "--show-sample") {
      opts.showSample = true;
    } else if (arg === "--json") {
      opts.json = true;
    } else {
      throw new InputError(`Unknown argument: ${arg}`);
    }
  }

  return opts;
}

function printHelp() {
  const text = [
    `no-silent-drops v${VERSION} (${SCHEMA_VERSION})`,
    "",
    "Usage:",
    "  node scripts/drop_check.mjs --before <path> --after <path> [options]",
    "  node scripts/drop_check.mjs --base <gitRef> [--repo <dir>] [options]",
    "",
    "Options:",
    "  --before <path>       Before snapshot file or directory",
    "  --after <path>        After snapshot file or directory",
    "  --base <gitRef>       Git base ref to diff against working tree (read-only)",
    "  --repo <dir>          Git repository directory for --base (default: cwd)",
    "  --id-key <col>        Primary key/ID column name for CSV/TSV/JSON/JSONL",
    "  --trunc-pct <n>       Truncation threshold percent (default: 20)",
    "  --scope <glob>        Allowed scope glob (repeatable or comma-separated)",
    "  --allowlist <json>    JSON allowlist with quantitative drop declarations",
    "  --summary <file>      Agent summary file for strict quantitative cross-check",
    "  --show-sample         Opt-in masked/redacted previews (Secret/PII firewall active)",
    "  --json                Emit ha-no-silent-drops/1.0.0 JSON report",
    "  --version, -v         Print version",
    "  --help, -h            Print this help",
    "",
    "Exit Codes:",
    "  0  CLEAN (0 UNDECLARED DROPS)",
    "  2  SILENT_DROP_DETECTED",
    "  1  INPUT_ERROR (fail-closed on missing or malformed input)",
    "",
  ].join("\n");
  process.stdout.write(text);
}

function main() {
  const argv = process.argv.slice(2);
  let wantJson = argv.includes("--json");
  try {
    const opts = parseCliArgs(argv);
    wantJson = opts.json;
    if (opts.help) {
      printHelp();
      process.exit(0);
    }
    if (opts.version) {
      process.stdout.write(`${VERSION}\n`);
      process.exit(0);
    }

    const report = runDropCheck(opts);
    if (opts.json) {
      process.stdout.write(JSON.stringify(report, null, 2) + "\n");
    } else {
      process.stdout.write(formatMarkdown(report));
    }
    process.exit(report.exitCode);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    const errReport = {
      schema: SCHEMA_VERSION,
      version: VERSION,
      status: "INPUT_ERROR",
      exitCode: 1,
      error: scrubSecretsAndPii(message),
      counts: {
        filesScanned: 0,
        silentDrops: 0,
        declaredDrops: 0,
        totalFindings: 0,
      },
      silentDrops: [],
      declaredDrops: [],
      durationMs: 0,
      disclaimer: DISCLAIMER,
    };
    if (wantJson) {
      process.stdout.write(JSON.stringify(errReport, null, 2) + "\n");
    } else {
      process.stderr.write(`INPUT_ERROR: ${errReport.error}\n`);
    }
    process.exit(1);
  }
}

const isDirectRun =
  process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isDirectRun) {
  main();
}

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { Finding } from './types.js';

export const BASELINE_FILENAME = 'nextaudit-baseline.json';
export const BASELINE_VERSION = 1;

export interface BaselineEntry {
  /** Stable fingerprint; survives unrelated edits that only shift line numbers. */
  fingerprint: string;
  ruleId: string;
  file: string;
  /** Line at the time the baseline was written (informational only). */
  line: number;
  message: string;
}

export interface Baseline {
  version: typeof BASELINE_VERSION;
  tool: 'nextaudit';
  findings: BaselineEntry[];
}

/**
 * Rules whose message embeds data that changes without the finding changing (advisory counts after
 * an `advisories.json` update, the list of missing headers). Their fingerprint ignores the message.
 */
const VOLATILE_MESSAGE_RULES = new Set(['NA004', 'NA006']);

/**
 * What identifies a finding besides rule/file/line. Volatile-message rules drop the message, except
 * NA006 keeps the detected `next@<version>` so a different vulnerable version is a new finding.
 */
function messageKey(f: Finding): string {
  if (!VOLATILE_MESSAGE_RULES.has(f.ruleId)) return f.message;
  return f.ruleId === 'NA006' ? (/^next@\S+/.exec(f.message)?.[0] ?? '') : '';
}

/** Locale-independent ordering so the committed file is identical on every machine. */
const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

const normalizeLine = (text: string): string => text.replace(/\s+/g, ' ').trim();

/** Trimmed, whitespace-normalised text of a 1-based line, or `''` when unavailable. */
function lineText(root: string, file: string, line: number, cache: Map<string, string[] | null>) {
  if (!cache.has(file)) {
    try {
      cache.set(file, readFileSync(resolve(root, file), 'utf8').split(/\r\n|\r|\n/));
    } catch {
      cache.set(file, null);
    }
  }
  return normalizeLine(cache.get(file)?.[line - 1] ?? '');
}

/**
 * Compute stable fingerprints for findings.
 *
 * A fingerprint hashes the rule id, the project-relative file, the whitespace-normalised source
 * line and the message — but not the line number — so adding code above a finding does not make
 * it look new. Identical findings in one file get an occurrence suffix (`-1`, `-2`, …) in report
 * order so they stay distinguishable; the suffix is positional, so a matcher should compare the
 * 32-char hash as a multiset rather than rely on the suffix. Returns one fingerprint per input finding, in order.
 */
export function fingerprintFindings(root: string, findings: Finding[]): string[] {
  const cache = new Map<string, string[] | null>();
  const seen = new Map<string, number>();
  const ordered = findings
    .map((f, index) => ({ f, index }))
    .sort((a, b) => a.f.line - b.f.line || a.f.column - b.f.column || a.index - b.index);
  const out: string[] = new Array<string>(findings.length);
  for (const { f, index } of ordered) {
    const text = lineText(root, f.file, f.line, cache);
    const hash = createHash('sha256')
      .update(
        [
          f.ruleId,
          f.file,
          // Unreadable file or out-of-range line: fall back to the line number so unrelated
          // findings in that file cannot hide each other.
          text === '' ? `line:${f.line}` : text,
          messageKey(f),
        ].join('\0'),
      )
      .digest('hex')
      .slice(0, 32);
    const n = (seen.get(hash) ?? 0) + 1;
    seen.set(hash, n);
    out[index] = `${hash}-${n}`;
  }
  return out;
}

/** Build the baseline document for a set of findings. Output is deterministic (no timestamps). */
export function createBaseline(root: string, findings: Finding[]): Baseline {
  const fingerprints = fingerprintFindings(root, findings);
  const entries = findings.map<BaselineEntry>((f, i) => ({
    fingerprint: fingerprints[i] as string,
    ruleId: f.ruleId,
    file: f.file,
    line: f.line,
    message: f.message,
  }));
  entries.sort(
    (a, b) =>
      cmp(a.file, b.file) ||
      a.line - b.line ||
      cmp(a.ruleId, b.ruleId) ||
      cmp(a.fingerprint, b.fingerprint),
  );
  return {
    version: BASELINE_VERSION,
    tool: 'nextaudit',
    findings: entries,
  };
}

export function formatBaseline(baseline: Baseline): string {
  return `${JSON.stringify(baseline, null, 2)}\n`;
}

export class BaselineError extends Error {}

const FINGERPRINT_RE = /^[0-9a-f]{32}(-\d+)?$/;

const hashOf = (fingerprint: string): string => fingerprint.replace(/-\d+$/, '');

/** Read and validate a baseline file. Throws {@link BaselineError} with a user-facing message. */
export function readBaseline(path: string): Baseline {
  let raw: string;
  try {
    raw = readFileSync(path, 'utf8');
  } catch (error) {
    throw new BaselineError(`cannot read baseline ${path}: ${(error as Error).message}`);
  }
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    throw new BaselineError(`baseline ${path} is not valid JSON`);
  }
  const doc = data as Partial<Baseline> | null;
  if (!doc || typeof doc !== 'object' || doc.tool !== 'nextaudit' || !Array.isArray(doc.findings)) {
    throw new BaselineError(
      `${path} is not a nextaudit baseline (run --baseline-write to create one)`,
    );
  }
  if (doc.version !== BASELINE_VERSION) {
    throw new BaselineError(
      `baseline ${path} has unsupported version ${String(doc.version)} (expected ${BASELINE_VERSION})`,
    );
  }
  for (const entry of doc.findings) {
    if (
      !entry ||
      typeof entry !== 'object' ||
      typeof entry.fingerprint !== 'string' ||
      !FINGERPRINT_RE.test(entry.fingerprint)
    ) {
      throw new BaselineError(
        `baseline ${path} contains an entry with a missing or malformed fingerprint`,
      );
    }
  }
  return doc as Baseline;
}

export interface BaselineResult {
  /** Findings that are not in the baseline. */
  findings: Finding[];
  /** Number of findings hidden because the baseline already records them. */
  baselined: number;
  /** Baseline entries that no longer match any finding (fixed, or the flagged code changed). */
  stale: number;
}

/**
 * Drop findings already recorded in the baseline. Fingerprints are compared as a multiset on the
 * hash (the positional `-n` suffix is ignored): if the baseline holds two identical findings and
 * the code now has three, exactly one — the last in report order — is reported as new.
 */
export function applyBaseline(
  root: string,
  findings: Finding[],
  baseline: Baseline,
): BaselineResult {
  const budget = new Map<string, number>();
  for (const entry of baseline.findings) {
    const hash = hashOf(entry.fingerprint);
    budget.set(hash, (budget.get(hash) ?? 0) + 1);
  }
  const fingerprints = fingerprintFindings(root, findings);
  const kept: Finding[] = [];
  let baselined = 0;
  findings.forEach((finding, i) => {
    const hash = hashOf(fingerprints[i] as string);
    const left = budget.get(hash) ?? 0;
    if (left > 0) {
      budget.set(hash, left - 1);
      baselined++;
    } else {
      kept.push(finding);
    }
  });
  let stale = 0;
  for (const left of budget.values()) stale += left;
  return { findings: kept, baselined, stale };
}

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
    const hash = createHash('sha256')
      .update(
        [
          f.ruleId,
          f.file,
          lineText(root, f.file, f.line, cache),
          VOLATILE_MESSAGE_RULES.has(f.ruleId) ? '' : f.message,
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

import { SEVERITIES, type AuditResult, type Finding, type RuleMeta } from '../types.js';
import { VERSION } from '../version.js';
import { countBySeverity } from './pretty.js';

/** Most suggested patches included in a markdown report. */
export const MARKDOWN_MAX_PATCHES = 10;

/** Findings listed in the table before the report is truncated (keeps PR comments under size limits). */
export const MARKDOWN_MAX_ROWS = 50;

/** Escape text that came from scanned source so it cannot break out of a table cell or inject markup. */
export function escapeMarkdown(text: string): string {
  return clean(text).replace(/[\\`*_{}[\]<>()#+!|~&@:]/g, (ch) => {
    if (ch === '<') return '&lt;';
    if (ch === '>') return '&gt;';
    if (ch === '&') return '&amp;';
    if (ch === '@') return '&#64;'; // no @mentions
    if (ch === ':') return '&#58;'; // no auto-links or :emoji:
    return `\\${ch}`;
  });
}

/** Flatten newlines and drop control / bidi-override / zero-width characters. */
function clean(text: string): string {
  return (
    text
      .replace(/\r?\n|\r/g, ' ')
      // eslint-disable-next-line no-control-regex
      .replace(/[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, '')
  );
}

/** Per-message cap so one pathological finding cannot blow GitHub's 65,536-char comment limit. */
export const MARKDOWN_MAX_MESSAGE = 300;

function shorten(text: string): string {
  const flat = clean(text);
  return flat.length > MARKDOWN_MAX_MESSAGE ? `${flat.slice(0, MARKDOWN_MAX_MESSAGE)}…` : flat;
}

const SAFE_URL = /^https?:\/\/[^\s()<>`|\\]+$/;

function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Wrap text in an inline code span that cannot be terminated by backticks inside the text. */
export function codeSpan(text: string): string {
  const flat = shorten(text).replace(/\|/g, '\\|');
  const longest = Math.max(0, ...(flat.match(/`+/g) ?? []).map((run) => run.length));
  const fence = '`'.repeat(longest + 1);
  return `${fence}${flat.startsWith('`') || flat.endsWith('`') ? ` ${flat} ` : flat}${fence}`;
}

const SEVERITY_ICON = { critical: '🟣', high: '🔴', medium: '🟡', low: '🔵' } as const;

/**
 * Markdown report meant for pull request comments and job summaries: a headline, a severity
 * breakdown, a findings table (worst first, capped at {@link MARKDOWN_MAX_ROWS}) and a short
 * "How to fix" list with one entry per triggered rule.
 */
export function formatMarkdown(result: AuditResult, rules: RuleMeta[] = []): string {
  const { findings } = result;
  const out: string[] = ['## nextaudit security report', ''];

  if (findings.length === 0) {
    out.push(
      result.warnings.length > 0
        ? `⚠️ **No issues found, but ${result.warnings.length} warning(s)** — some files may not have been analysed`
        : `✅ **No issues found** (${result.filesScanned} files scanned)`,
    );
    for (const w of result.warnings.slice(0, 5)) out.push(`- ${escapeMarkdown(shorten(w))}`);
  } else {
    const counts = countBySeverity(findings);
    const breakdown = SEVERITIES.filter((s) => counts[s] > 0)
      .map((s) => `${SEVERITY_ICON[s]} ${counts[s]} ${s}`)
      .join(' · ');
    const noun = findings.length === 1 ? 'issue' : 'issues';
    out.push(`**${findings.length} ${noun}** — ${breakdown}`, '');

    const sorted = [...findings].sort(
      (a: Finding, b: Finding) =>
        SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) ||
        compare(a.file, b.file) ||
        a.line - b.line ||
        a.column - b.column,
    );
    out.push('| Severity | Rule | Location | Message |', '| --- | --- | --- | --- |');
    for (const f of sorted.slice(0, MARKDOWN_MAX_ROWS)) {
      out.push(
        `| ${SEVERITY_ICON[f.severity]} ${f.severity} | ${codeSpan(f.ruleId)} | ${codeSpan(`${f.file}:${f.line}`)} | ${escapeMarkdown(shorten(f.message))} |`,
      );
    }
    if (sorted.length > MARKDOWN_MAX_ROWS) {
      out.push(
        '',
        `_…and ${sorted.length - MARKDOWN_MAX_ROWS} more. Run nextaudit locally for the full list._`,
      );
    }

    const ruleById = new Map(rules.map((r) => [r.id, r]));
    const triggered = [...new Set(findings.map((f) => f.ruleId))].sort();
    out.push('', '<details><summary>How to fix</summary>', '');
    for (const id of triggered) {
      const rule = ruleById.get(id);
      const docs = findings.find((f) => f.ruleId === id)?.docsUrl;
      const text = rule
        ? ` ${escapeMarkdown(`${rule.name} — ${rule.title}`)}: ${escapeMarkdown(rule.fix)}`
        : '';
      const link = docs && SAFE_URL.test(docs) ? ` ([docs](${docs}))` : '';
      out.push(`- ${codeSpan(id)}${text}${link}`);
    }
    out.push('', '</details>');

    const patches = sorted.filter((f) => f.suggestion).slice(0, MARKDOWN_MAX_PATCHES);
    if (patches.length > 0) {
      out.push('', '<details><summary>Suggested patches</summary>', '');
      for (const f of patches) {
        const body = f.suggestion ?? '';
        const longest = Math.max(2, ...[...body.matchAll(/`+/g)].map((m) => m[0].length));
        const fence = '`'.repeat(longest + 1);
        const lang = /^[-+] /m.test(body) ? 'diff' : 'js';
        out.push(
          `${codeSpan(f.ruleId)} ${codeSpan(`${f.file}:${f.line}`)}`,
          '',
          `${fence}${lang}`,
          body,
          fence,
          '',
        );
      }
      const total = sorted.filter((f) => f.suggestion).length;
      if (total > patches.length) {
        out.push(`_…and ${total - patches.length} more patches. Run nextaudit --fix locally._`, '');
      }
      out.push('</details>');
    }
  }

  const meta = [`nextaudit ${VERSION}`, `${result.filesScanned} files scanned`];
  if (result.apps) meta.push(`${result.apps.length} app${result.apps.length === 1 ? '' : 's'}`);
  if (result.suppressed > 0) meta.push(`${result.suppressed} suppressed`);
  if (result.baselined) meta.push(`${result.baselined} hidden by baseline`);
  if (result.warnings.length > 0) meta.push(`${result.warnings.length} warning(s)`);
  out.push('', `<sub>${meta.join(' · ')}</sub>`, '');
  return out.join('\n');
}

import {
  SEVERITIES,
  SEVERITY_RANK,
  type AuditResult,
  type Finding,
  type Severity,
} from '../types.js';

export interface Colors {
  bold(s: string): string;
  dim(s: string): string;
  red(s: string): string;
  yellow(s: string): string;
  blue(s: string): string;
  magenta(s: string): string;
  green(s: string): string;
  cyan(s: string): string;
  underline(s: string): string;
}

export function createColors(enabled: boolean): Colors {
  const wrap =
    (open: number, close: number) =>
    (s: string): string =>
      enabled ? `\u001b[${open}m${s}\u001b[${close}m` : s;
  return {
    bold: wrap(1, 22),
    dim: wrap(2, 22),
    underline: wrap(4, 24),
    red: wrap(31, 39),
    green: wrap(32, 39),
    yellow: wrap(33, 39),
    blue: wrap(34, 39),
    magenta: wrap(35, 39),
    cyan: wrap(36, 39),
  };
}

function severityLabel(severity: Severity, c: Colors): string {
  const text = severity.toUpperCase().padEnd(8);
  switch (severity) {
    case 'critical':
      return c.bold(c.magenta(text));
    case 'high':
      return c.bold(c.red(text));
    case 'medium':
      return c.yellow(text);
    default:
      return c.blue(text);
  }
}

export function countBySeverity(findings: Finding[]): Record<Severity, number> {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 } as Record<Severity, number>;
  for (const f of findings) counts[f.severity]++;
  return counts;
}

/** Human-friendly terminal report, grouped by file. */
export function formatPretty(result: AuditResult, options: { color: boolean }): string {
  const c = createColors(options.color);
  const out: string[] = [];
  const { findings } = result;

  const byFile = new Map<string, Finding[]>();
  for (const f of findings) byFile.set(f.file, [...(byFile.get(f.file) ?? []), f]);
  const files = [...byFile.keys()].sort((a, b) => {
    const worst = (file: string) =>
      Math.max(...(byFile.get(file) ?? []).map((f) => SEVERITY_RANK[f.severity]));
    return worst(b) - worst(a) || a.localeCompare(b);
  });

  for (const file of files) {
    out.push('', c.underline(c.bold(file)));
    const list = (byFile.get(file) ?? []).sort((a, b) => a.line - b.line || a.column - b.column);
    for (const f of list) {
      const pos = c.dim(`${f.line}:${f.column}`.padEnd(8));
      out.push(`  ${pos}${severityLabel(f.severity, c)}${c.cyan(f.ruleId)}  ${f.message}`);
      out.push(`  ${' '.repeat(16)}${c.green('fix')}  ${f.fix}`);
      out.push(`  ${' '.repeat(16)}${c.dim(`docs ${f.docsUrl}`)}`);
    }
  }

  out.push('');
  const counts = countBySeverity(findings);
  const fileWord = result.filesScanned === 1 ? 'file' : 'files';
  if (findings.length === 0) {
    out.push(
      c.green(c.bold(`✔ No issues found`)) + c.dim(` (${result.filesScanned} ${fileWord} scanned)`),
    );
  } else {
    const breakdown = SEVERITIES.filter((s) => counts[s] > 0)
      .map((s) => `${counts[s]} ${s}`)
      .join(', ');
    const noun = findings.length === 1 ? 'issue' : 'issues';
    out.push(
      c.red(c.bold(`✖ ${findings.length} ${noun}`)) +
        ` (${breakdown})` +
        c.dim(` in ${byFile.size} of ${result.filesScanned} scanned ${fileWord}`),
    );
  }
  const meta: string[] = [];
  if (result.nextVersion) meta.push(`next@${result.nextVersion}`);
  if (result.suppressed > 0) meta.push(`${result.suppressed} suppressed`);
  meta.push(`${result.durationMs}ms`);
  out.push(c.dim(`  ${meta.join(' · ')}`));
  for (const warning of result.warnings) out.push(c.yellow(`  ⚠ ${warning}`));
  out.push('');
  return out.join('\n');
}

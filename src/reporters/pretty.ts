import {
  SEVERITIES,
  SEVERITY_RANK,
  type AppSummary,
  type AuditResult,
  type Finding,
  type RuleMeta,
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
  const text = severity.toUpperCase().padEnd(10);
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

/**
 * Per-app summaries with finding counts taken from `result.findings`, so they stay correct after
 * `--baseline` / `--changed-since` have filtered the list.
 */
export function appsWithCurrentCounts(result: AuditResult): AppSummary[] {
  return (result.apps ?? []).map((app) => ({
    ...app,
    findings: result.findings.filter((f) => f.app === app.path).length,
  }));
}

export function countBySeverity(findings: Finding[]): Record<Severity, number> {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 } as Record<Severity, number>;
  for (const f of findings) counts[f.severity]++;
  return counts;
}

/**
 * Human-friendly terminal report, grouped by file, followed by one "how to fix" entry per triggered
 * rule. Per-finding fixes are printed inline only when they differ from the rule's default.
 */
export function formatPretty(
  result: AuditResult,
  options: { color: boolean; rules?: RuleMeta[] },
): string {
  const c = createColors(options.color);
  const out: string[] = [];
  const { findings } = result;
  const ruleById = new Map((options.rules ?? []).map((r) => [r.id, r]));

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
      const defaultFix = ruleById.get(f.ruleId)?.fix;
      if (f.fix && f.fix !== defaultFix) out.push(`  ${' '.repeat(25)}${c.green('→')} ${f.fix}`);
      if (f.suggestion) {
        out.push(`  ${' '.repeat(25)}${c.green('Suggested patch:')}`);
        for (const line of f.suggestion.split('\n')) out.push(`  ${' '.repeat(27)}${c.dim(line)}`);
      }
    }
  }

  const triggered = [...new Set(findings.map((f) => f.ruleId))].sort();
  if (triggered.length > 0) {
    out.push('', c.bold('How to fix'));
    for (const id of triggered) {
      const rule = ruleById.get(id);
      const docs = findings.find((f) => f.ruleId === id)?.docsUrl ?? '';
      out.push(
        `  ${c.cyan(id)}  ${c.bold(rule?.name ?? '')}${rule ? c.dim(` · ${rule.title}`) : ''}`,
      );
      if (rule) out.push(`         ${rule.fix}`);
      out.push(`         ${c.dim(docs)}`);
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
  if (result.apps) {
    out.push(c.bold('  Apps'));
    for (const app of appsWithCurrentCounts(result)) {
      const version = app.nextVersion ? c.dim(` next@${app.nextVersion}`) : '';
      const count =
        app.findings === 0
          ? c.green('no issues')
          : c.red(`${app.findings} ${app.findings === 1 ? 'issue' : 'issues'}`);
      out.push(`    ${app.path}${version}  ${count}`);
    }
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

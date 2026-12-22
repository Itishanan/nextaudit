// Renders the GitHub Actions job summary (Markdown) from a `nextaudit --json` report.
// Used by action.yml via scripts/action-run.mjs; kept dependency-free and side-effect-free.

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low'];
const ICONS = { critical: '🟣', high: '🔴', medium: '🟠', low: '🟡' };
const MAX_ROWS = 50;

/** Escape text that comes from the scanned repository before putting it in a Markdown table. */
export function escapeCell(value) {
  return (
    String(value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/`/g, "'")
      .replace(/[\\|[\]()!*_~]/g, '\\$&')
      // no @mentions / #123 cross-references from repository content
      .replace(/[@#]/g, '$&\u200b')
      .replace(/\r?\n/g, ' ')
      .trim()
  );
}

function truncate(text, max) {
  const chars = [...text];
  return chars.length > max ? `${chars.slice(0, max - 1).join('')}…` : text;
}

/** Inline code span: backslashes are literal there, so only strip what could end the span. */
function codeSpan(text) {
  return `\`${String(text)
    .replace(/[`\r\n]/g, ' ')
    .replace(/\|/g, '\\|')}\``;
}

/**
 * @param {{ version?: string, summary: Record<string, number>, findings: Array<Record<string, any>> }} report
 * @param {{ failOn?: string, gateFailed?: boolean }} [options]
 */
export function renderSummary(report, options = {}) {
  const { summary, findings } = report;
  const lines = [];
  lines.push('## nextaudit results', '');

  if (findings.length === 0) {
    lines.push(
      `✅ No findings in ${summary.filesScanned} scanned file(s).` +
        (summary.suppressed ? ` (${summary.suppressed} suppressed)` : ''),
      '',
    );
    return lines.join('\n');
  }

  const counts = SEVERITY_ORDER.filter((s) => summary[s] > 0).map(
    (s) => `${ICONS[s]} ${summary[s]} ${s}`,
  );
  lines.push(
    `**${summary.total} finding(s)** in ${summary.filesScanned} scanned file(s): ${counts.join(' · ')}` +
      (summary.suppressed ? ` · ${summary.suppressed} suppressed` : ''),
    '',
  );
  if (options.gateFailed) {
    lines.push(
      `❌ Failing the job: at least one finding is at or above \`${options.failOn ?? 'the configured'}\` severity.`,
      '',
    );
  }

  lines.push('| Severity | Rule | Location | Message |', '| --- | --- | --- | --- |');
  const sorted = [...findings].sort(
    (a, b) =>
      SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) ||
      a.file.localeCompare(b.file) ||
      a.line - b.line,
  );
  for (const f of sorted.slice(0, MAX_ROWS)) {
    const rule = /^https:\/\/[^\s()<>]+$/.test(f.docsUrl ?? '')
      ? `[${escapeCell(f.ruleId)}](${f.docsUrl}) ${escapeCell(f.ruleName)}`
      : `${escapeCell(f.ruleId)} ${escapeCell(f.ruleName)}`;
    lines.push(
      `| ${ICONS[f.severity] ?? ''} ${f.severity} | ${rule} | ${codeSpan(`${f.file}:${f.line}`)} | ${escapeCell(truncate(f.message, 200))} |`,
    );
  }
  if (sorted.length > MAX_ROWS) {
    lines.push(
      '',
      `…and ${sorted.length - MAX_ROWS} more. See the SARIF report / code scanning alerts for the full list.`,
    );
  }
  lines.push('');
  return lines.join('\n');
}

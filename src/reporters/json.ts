import type { AuditResult } from '../types.js';
import { VERSION } from '../version.js';
import { appsWithCurrentCounts, countBySeverity } from './pretty.js';

export function formatJson(result: AuditResult): string {
  return `${JSON.stringify(
    {
      tool: 'nextaudit',
      version: VERSION,
      root: result.root,
      nextVersion: result.nextVersion,
      ...(result.apps ? { apps: appsWithCurrentCounts(result) } : {}),
      summary: {
        total: result.findings.length,
        ...countBySeverity(result.findings),
        suppressed: result.suppressed,
        ...(result.baselined === undefined ? {} : { baselined: result.baselined }),
        filesScanned: result.filesScanned,
        durationMs: result.durationMs,
      },
      findings: result.findings,
      warnings: result.warnings,
    },
    null,
    2,
  )}\n`;
}

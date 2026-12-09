import { createHash } from 'node:crypto';
import { isAbsolute, join, relative, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import type { AuditResult, Rule, Severity } from '../types.js';
import { DOCS_BASE } from '../audit.js';
import { HOMEPAGE, VERSION } from '../version.js';

/** SARIF `level` for a nextaudit severity. */
const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
};

/**
 * GitHub code scanning reads `security-severity` (0.0–10.0) to bucket alerts into
 * critical (≥9.0) / high (7.0–8.9) / medium (4.0–6.9) / low (0.1–3.9).
 */
const SECURITY_SEVERITY: Record<Severity, string> = {
  critical: '9.5',
  high: '8.0',
  medium: '5.5',
  low: '3.0',
};

export interface SarifOptions {
  /**
   * Directory that artifact URIs are made relative to. Defaults to the current working directory
   * so that `nextaudit apps/web --sarif` run from the repository root yields `apps/web/...` paths,
   * which is what GitHub code scanning expects.
   */
  baseDir?: string;
}

/** SARIF 2.1.0 log suitable for `github/codeql-action/upload-sarif`. */
export function formatSarif(
  result: AuditResult,
  rules: Rule[],
  options: SarifOptions = {},
): string {
  const ruleIndex = new Map(rules.map((r, i) => [r.id, i]));
  const requestedBase = options.baseDir ?? process.cwd();
  const fromBase = relative(requestedBase, result.root);
  const rootIsInsideBase = !fromBase.startsWith('..') && !isAbsolute(fromBase);
  const baseDir = rootIsInsideBase ? requestedBase : result.root;
  const toUri = (file: string): string =>
    relative(baseDir, join(result.root, file)).split(sep).join('/');
  const baseUri = pathToFileURL(baseDir).href.replace(/\/?$/, '/');
  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'nextaudit',
            version: VERSION,
            semanticVersion: VERSION,
            informationUri: HOMEPAGE,
            rules: rules.map((rule) => ({
              id: rule.id,
              name: rule.name,
              shortDescription: { text: rule.title },
              fullDescription: { text: rule.description },
              helpUri: `${DOCS_BASE}/${rule.id}.md`,
              help: {
                text: `${rule.description}\n\nFix: ${rule.fix}`,
                markdown: `${rule.description}\n\n**Fix:** ${rule.fix}\n\n[Documentation](${DOCS_BASE}/${rule.id}.md)`,
              },
              defaultConfiguration: { level: LEVEL[rule.severity] },
              properties: {
                tags: ['security', 'nextjs'],
                precision: 'medium',
                'problem.severity':
                  LEVEL[rule.severity] === 'note' ? 'recommendation' : LEVEL[rule.severity],
                'security-severity': SECURITY_SEVERITY[rule.severity],
              },
            })),
          },
        },
        automationDetails: { id: 'nextaudit/' },
        columnKind: 'utf16CodeUnits',
        originalUriBaseIds: {
          '%SRCROOT%': { uri: baseUri },
        },
        results: result.findings.map((f) => ({
          ruleId: f.ruleId,
          ...(ruleIndex.has(f.ruleId) ? { ruleIndex: ruleIndex.get(f.ruleId) } : {}),
          level: LEVEL[f.severity],
          message: { text: `${f.message}\nFix: ${f.fix}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: toUri(f.file), uriBaseId: '%SRCROOT%' },
                region: { startLine: f.line, startColumn: f.column },
              },
            },
          ],
          partialFingerprints: {
            'nextaudit/v1': createHash('sha256')
              .update(`${f.ruleId}|${f.file}|${f.message}`)
              .digest('hex')
              .slice(0, 32),
          },
          properties: {
            'security-severity': SECURITY_SEVERITY[f.severity],
            severity: f.severity,
          },
        })),
      },
    ],
  };
  return `${JSON.stringify(sarif, null, 2)}\n`;
}

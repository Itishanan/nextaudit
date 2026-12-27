import { existsSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import picomatch from 'picomatch';
import { ConfigError, loadConfig, resolveConfig } from './config.js';
import { detectNextVersion } from './next-version.js';
import { ProjectContext } from './project.js';
import { rules as builtinRules } from './rules/index.js';
import { SuppressionIndex } from './suppress.js';
import {
  SEVERITY_RANK,
  type AuditResult,
  type Finding,
  type NextAuditConfig,
  type Rule,
  type Severity,
} from './types.js';

export const DOCS_BASE = 'https://github.com/Itishanan/nextaudit/blob/main/docs/rules';

export function docsUrl(ruleId: string): string {
  return `${DOCS_BASE}/${ruleId}.md`;
}

export interface AuditOptions {
  /** Inline config; merged over defaults. Takes precedence over `configPath` / config file. */
  config?: Partial<NextAuditConfig>;
  /** Explicit config file path. Defaults to `<root>/nextaudit.config.json` when present. */
  configPath?: string;
  /** Rules to run. Defaults to all built-in rules. */
  rules?: Rule[];
}

/** Resolve the effective severity of a rule, or `null` when it is disabled. */
function ruleSetting(rule: Rule, config: NextAuditConfig): Severity | null {
  const setting = config.rules[rule.id] ?? config.rules[rule.name];
  if (setting === 'off') return null;
  return setting ?? rule.severity;
}

/** Run nextaudit against a Next.js project directory. */
export async function audit(rootInput: string, options: AuditOptions = {}): Promise<AuditResult> {
  const started = Date.now();
  const root = resolve(rootInput);
  if (!existsSync(root) || !statSync(root).isDirectory()) {
    throw new ConfigError(`Not a directory: ${rootInput}`);
  }

  const warnings: string[] = [];
  let config: NextAuditConfig;
  if (options.config) {
    const resolved = resolveConfig(options.config, 'options.config');
    config = resolved.config;
    warnings.push(...resolved.warnings);
  } else {
    const loaded = loadConfig(root, options.configPath);
    config = loaded.config;
    warnings.push(...loaded.warnings);
  }

  const ctx = new ProjectContext(root, config);
  const ruleList = options.rules ?? builtinRules;
  const knownKeys = new Set(ruleList.flatMap((r) => [r.id, r.name]));
  for (const key of Object.keys(config.rules)) {
    if (!knownKeys.has(key)) warnings.push(`config: unknown rule "${key}" in "rules"`);
  }

  const isIgnored =
    config.ignore.length > 0 ? picomatch(config.ignore, { dot: true }) : () => false;
  const suppressionCache = new Map<string, SuppressionIndex | null>();
  const suppressionFor = (file: string): SuppressionIndex | null => {
    if (!suppressionCache.has(file)) {
      const text = ctx.readText(file);
      suppressionCache.set(file, text === null ? null : new SuppressionIndex(text));
    }
    return suppressionCache.get(file) ?? null;
  };

  const findings: Finding[] = [];
  let suppressed = 0;
  for (const rule of ruleList) {
    const severity = ruleSetting(rule, config);
    if (severity === null) continue;
    let raw;
    try {
      raw = rule.run(ctx);
    } catch (error) {
      warnings.push(`${rule.id}: rule crashed (${(error as Error).message}); please report this`);
      continue;
    }
    const override = config.rules[rule.id] ?? config.rules[rule.name];
    for (const f of raw) {
      if (isIgnored(f.file)) continue;
      if (suppressionFor(f.file)?.isSuppressed(rule.id, f.line)) {
        suppressed++;
        continue;
      }
      findings.push({
        ruleId: rule.id,
        ruleName: rule.name,
        // An explicit config override wins over per-finding severities.
        severity: override && override !== 'off' ? override : (f.severity ?? severity),
        message: f.message,
        file: f.file,
        line: f.line,
        column: f.column ?? 1,
        fix: f.fix ?? rule.fix,
        docsUrl: docsUrl(rule.id),
        ...(f.suggestion ? { suggestion: f.suggestion } : {}),
      });
    }
  }

  findings.sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      a.file.localeCompare(b.file) ||
      a.line - b.line ||
      a.column - b.column ||
      a.ruleId.localeCompare(b.ruleId),
  );

  const nextVersion = detectNextVersion(ctx)?.version ?? null;
  return {
    root,
    findings,
    filesScanned: ctx.files.length,
    suppressed,
    nextVersion,
    warnings: [...warnings, ...ctx.warnings],
    durationMs: Date.now() - started,
    failOn: config.failOn,
  };
}

/** Should the CLI fail for these findings given a `failOn` threshold? */
export function shouldFail(findings: Finding[], failOn: Severity | 'none'): boolean {
  if (failOn === 'none') return false;
  return findings.some((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK[failOn]);
}

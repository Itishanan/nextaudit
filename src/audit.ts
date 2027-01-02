import { existsSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import picomatch from 'picomatch';
import { CONFIG_FILENAME, ConfigError, loadConfig, resolveConfig } from './config.js';
import { detectNextVersion } from './next-version.js';
import { ProjectContext, discoverFiles } from './project.js';
import { findWorkspaceApps, workspacePatterns } from './workspaces.js';
import { rules as builtinRules } from './rules/index.js';
import { SuppressionIndex } from './suppress.js';
import {
  SEVERITY_RANK,
  type AppSummary,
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

  const ruleList = options.rules ?? builtinRules;
  const knownKeys = new Set(ruleList.flatMap((r) => [r.id, r.name]));
  for (const key of Object.keys(config.rules)) {
    if (!knownKeys.has(key)) warnings.push(`config: unknown rule "${key}" in "rules"`);
  }

  const isIgnored =
    config.ignore.length > 0 ? picomatch(config.ignore, { dot: true }) : () => false;

  // A workspace root without a Next.js app of its own is scanned app by app.
  const appPaths = findWorkspaceApps(root);
  const scans =
    appPaths.length === 0
      ? [{ app: null as string | null, ctx: new ProjectContext(root, config) }]
      : appPaths.map((app) => {
          const appRoot = join(root, app);
          // Nested apps are scanned on their own; ignore globs are relative to the scanned root.
          const nested = appPaths.filter((o) => o !== app && o.startsWith(`${app}/`));
          const files = discoverFiles(appRoot).filter(
            (f) =>
              !isIgnored(`${app}/${f}`) && !nested.some((n) => `${app}/${f}`.startsWith(`${n}/`)),
          );
          return {
            app: app as string | null,
            ctx: new ProjectContext(appRoot, config, files, root),
          };
        });

  if (appPaths.length === 0 && existsSync(join(root, 'pnpm-workspace.yaml'))) {
    if (workspacePatterns(root).length === 0) {
      warnings.push('pnpm-workspace.yaml: no "packages" patterns found, scanning the root only');
    }
  }
  for (const app of appPaths) {
    if (existsSync(join(root, app, CONFIG_FILENAME))) {
      warnings.push(
        `${app}/${CONFIG_FILENAME}: per-app config is not supported, using the root config`,
      );
    }
  }

  const findings: Finding[] = [];
  const summaries: AppSummary[] = [];
  let suppressed = 0;
  let filesScanned = 0;
  const ctxWarnings: string[] = [];
  for (const { app, ctx } of scans) {
    if (app && ctx.files.length === 0) continue; // an app that is fully ignored is not reported
    const prefix = app ? `${app}/` : '';
    const suppressionCache = new Map<string, SuppressionIndex | null>();
    const suppressionFor = (file: string): SuppressionIndex | null => {
      if (!suppressionCache.has(file)) {
        const text = ctx.readText(file);
        suppressionCache.set(file, text === null ? null : new SuppressionIndex(text));
      }
      return suppressionCache.get(file) ?? null;
    };
    const appFindingStart = findings.length;
    for (const rule of ruleList) {
      const severity = ruleSetting(rule, config);
      if (severity === null) continue;
      let raw;
      try {
        raw = rule.run(ctx);
      } catch (error) {
        const where = app ? ` in ${app}` : '';
        warnings.push(
          `${rule.id}: rule crashed${where} (${(error as Error).message}); please report this`,
        );
        continue;
      }
      const override = config.rules[rule.id] ?? config.rules[rule.name];
      for (const f of raw) {
        if (isIgnored(`${prefix}${f.file}`)) continue;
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
          file: `${prefix}${f.file}`,
          ...(app ? { app } : {}),
          line: f.line,
          column: f.column ?? 1,
          fix: f.fix ?? rule.fix,
          docsUrl: docsUrl(rule.id),
          ...(f.suggestion ? { suggestion: f.suggestion } : {}),
        });
      }
    }
    const version = detectNextVersion(ctx)?.version ?? null;
    filesScanned += ctx.files.length;
    ctxWarnings.push(...ctx.warnings.map((w) => `${prefix}${w}`));
    if (app) {
      summaries.push({
        path: app,
        filesScanned: ctx.files.length,
        findings: findings.length - appFindingStart,
        nextVersion: version,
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

  let nextVersion: string | null;
  if (appPaths.length === 0) {
    nextVersion = detectNextVersion(scans[0]!.ctx)?.version ?? null;
  } else {
    const versions = new Set(summaries.map((s) => s.nextVersion));
    nextVersion = versions.size === 1 ? ([...versions][0] ?? null) : null;
  }
  return {
    root,
    findings,
    filesScanned,
    suppressed,
    nextVersion,
    ...(appPaths.length > 0 ? { apps: summaries } : {}),
    warnings: [...warnings, ...ctxWarnings],
    durationMs: Date.now() - started,
    failOn: config.failOn,
  };
}

/** Should the CLI fail for these findings given a `failOn` threshold? */
export function shouldFail(findings: Finding[], failOn: Severity | 'none'): boolean {
  if (failOn === 'none') return false;
  return findings.some((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK[failOn]);
}

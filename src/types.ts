import type { ProjectContext } from './project.js';

export const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const;
export type Severity = (typeof SEVERITIES)[number];

/** Numeric rank used for sorting and `--fail-on` comparisons (higher = worse). */
export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export interface Finding {
  /** Rule id, e.g. `NA001`. */
  ruleId: string;
  /** Rule slug, e.g. `server-action-no-auth`. */
  ruleName: string;
  severity: Severity;
  message: string;
  /** Path relative to the scanned root (POSIX). */
  file: string;
  /** Monorepo only: root-relative path of the Next.js app the finding belongs to. */
  app?: string;
  /** 1-based line. */
  line: number;
  /** 1-based column. */
  column: number;
  /** Actionable remediation hint. */
  fix: string;
  /** Link to the rule documentation. */
  docsUrl: string;
  /**
   * Ready-to-paste patch or snippet for this finding, when the rule can offer one. Never applied
   * automatically; the CLI only shows it with `--fix`.
   */
  suggestion?: string;
}

/** What a rule reports before the engine decorates it with rule metadata. */
export interface RawFinding {
  message: string;
  file: string;
  line: number;
  column?: number;
  fix?: string;
  /** Overrides the rule's default severity for this specific finding. */
  severity?: Severity;
  /** Ready-to-paste patch or snippet (see `Finding.suggestion`). */
  suggestion?: string;
}

export interface RuleMeta {
  id: string;
  name: string;
  title: string;
  severity: Severity;
  description: string;
  /** Default remediation hint, used when a finding does not provide one. */
  fix: string;
}

export interface Rule extends RuleMeta {
  run(ctx: ProjectContext): RawFinding[];
}

export type RuleSetting = 'off' | Severity;

export interface NextAuditConfig {
  /** Disable rules (`"off"`) or override their severity. Keys are rule ids or names. */
  rules: Record<string, RuleSetting>;
  /** Extra glob patterns (relative to the project root) to skip. */
  ignore: string[];
  /** Extra function names (supports `*` wildcards) that count as an auth/session check. */
  authFunctions: string[];
  /** Extra function names (supports `*` wildcards) that count as HTML sanitizers. */
  sanitizers: string[];
  /** `NEXT_PUBLIC_*` variable names that are known to be safe to expose. */
  publicEnvAllowlist: string[];
  /** Server action names (supports `*` wildcards) that are intentionally public, e.g. `signIn`. */
  publicActions: string[];
  /** Extra function names (supports `*` wildcards) that count as a rate limiter, e.g. `enforceLimit`. */
  rateLimitFunctions: string[];
  /** Minimum severity that makes the CLI exit non-zero. */
  failOn: Severity | 'none';
}

export interface AuditResult {
  root: string;
  findings: Finding[];
  /** Number of source/env files that were scanned. */
  filesScanned: number;
  /** Findings silenced by `nextaudit-ignore` comments. */
  suppressed: number;
  /** Findings hidden because a `--baseline` file already records them (set only with `--baseline`). */
  baselined?: number;
  /** Detected `next` version, if any (`null` when absent or when apps in a monorepo differ). */
  nextVersion: string | null;
  /** Monorepo only: the Next.js apps that were scanned, one entry per app. */
  apps?: AppSummary[];
  /** Non-fatal problems such as files that failed to parse. */
  warnings: string[];
  durationMs: number;
  /** Effective `failOn` threshold from the config. */
  failOn: Severity | 'none';
}

/** Per-app summary for monorepo scans. */
export interface AppSummary {
  /** Root-relative POSIX path of the app, e.g. `apps/web`. */
  path: string;
  filesScanned: number;
  findings: number;
  nextVersion: string | null;
}

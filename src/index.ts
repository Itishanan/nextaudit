export { audit, shouldFail, docsUrl, type AuditOptions } from './audit.js';
export {
  loadConfig,
  resolveConfig,
  ConfigError,
  CONFIG_FILENAME,
  DEFAULT_CONFIG,
  DEFAULT_AUTH_FUNCTIONS,
  DEFAULT_SANITIZERS,
  DEFAULT_PUBLIC_ACTIONS,
} from './config.js';
export { rules } from './rules/index.js';
export { formatPretty } from './reporters/pretty.js';
export { formatJson } from './reporters/json.js';
export { formatSarif, type SarifOptions } from './reporters/sarif.js';
export { ProjectContext } from './project.js';
export { findWorkspaceApps, workspacePatterns } from './workspaces.js';
export { VERSION } from './version.js';
export {
  SEVERITIES,
  SEVERITY_RANK,
  type AppSummary,
  type AuditResult,
  type Finding,
  type NextAuditConfig,
  type RawFinding,
  type Rule,
  type RuleMeta,
  type RuleSetting,
  type Severity,
} from './types.js';
export {
  createBaseline,
  fingerprintFindings,
  formatBaseline,
  BASELINE_FILENAME,
  type Baseline,
  type BaselineEntry,
} from './baseline.js';

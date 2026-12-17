import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { SEVERITIES, type NextAuditConfig, type RuleSetting, type Severity } from './types.js';

export const CONFIG_FILENAME = 'nextaudit.config.json';

/** Directories that are never scanned. */
export const DEFAULT_IGNORED_DIRS = [
  'node_modules',
  '.git',
  '.next',
  '.vercel',
  '.turbo',
  '.swc',
  'out',
  'dist',
  'build',
  'coverage',
  'storybook-static',
];

/**
 * Function names that count as an authentication / session check.
 * `*` is a wildcard. Extend with `authFunctions` in nextaudit.config.json.
 */
export const DEFAULT_AUTH_FUNCTIONS = [
  'auth',
  'getAuth',
  'getServerSession',
  'getServerAuthSession',
  'getSession',
  'getCurrentUser',
  'currentUser',
  'getUser',
  'getUserOrThrow',
  'getKindeServerSession',
  'validateRequest',
  'withAuth',
  'withApiAuthRequired',
  'withPageAuthRequired',
  'withMiddlewareAuthRequired',
  'isAuthenticated',
  'authorize',
  'protect',
  'clerkMiddleware',
  'authMiddleware',
  'getIronSession',
  'getTokens',
  'getToken',
  'constructEvent', // Stripe webhook signature verification
  'constructEventAsync',
  'verify*',
  'requireAuth*',
  'requireUser*',
  'requireSession*',
  'requireAdmin*',
  'requireRole*',
  'ensureAuth*',
  'checkAuth*',
  'assertAuth*',
  'assertUser*',
];

/** Functions that sanitize HTML. Matched against the full dotted callee and its last segment. */
export const DEFAULT_SANITIZERS = [
  'sanitize*',
  'DOMPurify.sanitize',
  'purify.sanitize',
  'xss',
  'filterXSS',
  'insane',
  'escapeHtml',
  'escapeHTML',
];

/** Server actions that are public by design (authentication flows, newsletter forms, ...). */
export const DEFAULT_PUBLIC_ACTIONS = [
  'signIn*',
  'signin*',
  'signUp*',
  'signup*',
  'signOut*',
  'signout*',
  'logIn*',
  'login*',
  'logOut*',
  'logout*',
  'register*',
  'forgotPassword*',
  'resetPassword*',
  'requestPasswordReset*',
  'verifyEmail*',
  'subscribe*',
  'joinWaitlist*',
  'joinNewsletter*',
  'contact*',
  'submitContact*',
];

export const DEFAULT_CONFIG: NextAuditConfig = {
  rules: {},
  ignore: [],
  authFunctions: DEFAULT_AUTH_FUNCTIONS,
  sanitizers: DEFAULT_SANITIZERS,
  publicEnvAllowlist: [],
  publicActions: DEFAULT_PUBLIC_ACTIONS,
  rateLimitFunctions: [],
  failOn: 'high',
};

export class ConfigError extends Error {
  override name = 'ConfigError';
}

const STRING_ARRAY_KEYS = [
  'ignore',
  'authFunctions',
  'sanitizers',
  'publicEnvAllowlist',
  'publicActions',
  'rateLimitFunctions',
] as const;
const KNOWN_KEYS = new Set<string>(['$schema', 'rules', 'failOn', ...STRING_ARRAY_KEYS]);

function isSeverity(value: unknown): value is Severity {
  return typeof value === 'string' && (SEVERITIES as readonly string[]).includes(value);
}

/**
 * Validate a user config object and merge it with the defaults.
 * Arrays extend the defaults rather than replacing them.
 */
export function resolveConfig(
  user: Partial<NextAuditConfig> | Record<string, unknown> = {},
  source = 'config',
): { config: NextAuditConfig; warnings: string[] } {
  const warnings: string[] = [];
  if (typeof user !== 'object' || user === null || Array.isArray(user)) {
    throw new ConfigError(`${source}: expected a JSON object`);
  }
  const raw = user as Record<string, unknown>;
  for (const key of Object.keys(raw)) {
    if (!KNOWN_KEYS.has(key)) warnings.push(`${source}: unknown option "${key}" ignored`);
  }

  const config: NextAuditConfig = {
    ...DEFAULT_CONFIG,
    rules: {},
    ignore: [...DEFAULT_CONFIG.ignore],
    authFunctions: [...DEFAULT_CONFIG.authFunctions],
    sanitizers: [...DEFAULT_CONFIG.sanitizers],
    publicEnvAllowlist: [...DEFAULT_CONFIG.publicEnvAllowlist],
    publicActions: [...DEFAULT_CONFIG.publicActions],
    rateLimitFunctions: [...DEFAULT_CONFIG.rateLimitFunctions],
  };

  for (const key of STRING_ARRAY_KEYS) {
    const value = raw[key];
    if (value === undefined) continue;
    if (!Array.isArray(value) || value.some((v) => typeof v !== 'string')) {
      throw new ConfigError(`${source}: "${key}" must be an array of strings`);
    }
    config[key] = [...config[key], ...(value as string[])];
  }

  if (raw.rules !== undefined) {
    if (typeof raw.rules !== 'object' || raw.rules === null || Array.isArray(raw.rules)) {
      throw new ConfigError(`${source}: "rules" must be an object of { ruleId: "off" | severity }`);
    }
    for (const [ruleKey, setting] of Object.entries(raw.rules as Record<string, unknown>)) {
      if (setting !== 'off' && !isSeverity(setting)) {
        throw new ConfigError(
          `${source}: rules.${ruleKey} must be "off" or one of ${SEVERITIES.join(', ')}`,
        );
      }
      config.rules[ruleKey] = setting as RuleSetting;
    }
  }

  if (raw.failOn !== undefined) {
    if (raw.failOn !== 'none' && !isSeverity(raw.failOn)) {
      throw new ConfigError(
        `${source}: "failOn" must be "none" or one of ${SEVERITIES.join(', ')}`,
      );
    }
    config.failOn = raw.failOn;
  }

  return { config, warnings };
}

/** Load `nextaudit.config.json` from `root` (or an explicit path). Missing file → defaults. */
export function loadConfig(
  root: string,
  explicitPath?: string,
): { config: NextAuditConfig; warnings: string[]; path: string | null } {
  const path = explicitPath ? resolve(explicitPath) : resolve(root, CONFIG_FILENAME);
  if (!existsSync(path)) {
    if (explicitPath) throw new ConfigError(`Config file not found: ${explicitPath}`);
    return { ...resolveConfig({}), path: null };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    throw new ConfigError(`${path}: invalid JSON (${(error as Error).message})`);
  }
  return { ...resolveConfig(parsed as Record<string, unknown>, CONFIG_FILENAME), path };
}

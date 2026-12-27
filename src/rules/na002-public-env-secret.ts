import { columnOf, keyName, lineOf, walk } from '../ast.js';
import type { RawFinding, Rule, Severity } from '../types.js';

const PREFIX = 'NEXT_PUBLIC_';

/** Name tokens that suggest a secret (matched against `_`-separated words). */
const SECRET_WORDS = new Set([
  'SECRET',
  'SECRETS',
  'PRIVATE',
  'PASSWORD',
  'PASSWD',
  'PWD',
  'PASS',
  'TOKEN',
  'CREDENTIAL',
  'CREDENTIALS',
  'KEY',
  'APIKEY',
]);

/** Multi-word suffixes that suggest credentials. */
const SECRET_PHRASES = [
  'SERVICE_ROLE',
  'DATABASE_URL',
  'DB_URL',
  'CONNECTION_STRING',
  'MONGODB_URI',
  'MONGO_URI',
  'POSTGRES_URL',
  'REDIS_URL',
];

/**
 * Suffixes of NEXT_PUBLIC_ names that are public by design. Matched on `_` boundaries against the
 * part after `NEXT_PUBLIC_`.
 */
export const KNOWN_PUBLIC_SUFFIXES = [
  'ANON_KEY', // Supabase anon key (protected by RLS)
  'PUBLISHABLE_KEY', // Stripe / Clerk / Supabase publishable keys
  'PUBLIC_KEY', // VAPID / public crypto keys
  'SITE_KEY', // reCAPTCHA / Turnstile / hCaptcha
  'SITEKEY',
  'FIREBASE_API_KEY', // Firebase web config is public by design
  'SEARCH_KEY', // Algolia search-only key
  'SEARCH_API_KEY',
  'SEARCH_ONLY_API_KEY',
  'POSTHOG_KEY', // PostHog project key (phc_…)
  'POSTHOG_API_KEY',
  'MAPBOX_TOKEN', // Mapbox public tokens (pk.…)
  'MAPBOX_ACCESS_TOKEN',
  'MAPS_API_KEY', // Google Maps JS API keys (restrict by HTTP referrer)
  'SEGMENT_WRITE_KEY',
  'AMPLITUDE_API_KEY',
  'MIXPANEL_TOKEN',
  'PUSHER_KEY',
  'PUSHER_APP_KEY',
  'CLIENT_KEY',
];

interface ValueSignal {
  label: string;
  test: (value: string) => boolean;
}

function decodeJwtPayload(token: string): Record<string, unknown> | null {
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[1]) return null;
  try {
    const json = Buffer.from(parts[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString(
      'utf8',
    );
    const payload: unknown = JSON.parse(json);
    return typeof payload === 'object' && payload !== null
      ? (payload as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

/** Value shapes that are unambiguously secret. The value itself is never printed. */
const SECRET_VALUES: ValueSignal[] = [
  { label: 'a Stripe secret key', test: (v) => /^(sk|rk)_(live|test)_[A-Za-z0-9]{10,}/.test(v) },
  { label: 'a Stripe webhook secret', test: (v) => /^whsec_[A-Za-z0-9]{10,}/.test(v) },
  { label: 'a Supabase secret key', test: (v) => /^sb_secret_[A-Za-z0-9_-]{10,}/.test(v) },
  {
    label: 'a GitHub token',
    test: (v) =>
      /^(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}$/.test(v) || /^github_pat_\w{20,}$/.test(v),
  },
  { label: 'a Slack token', test: (v) => /^xox[abposr]-[A-Za-z0-9-]{10,}/.test(v) },
  { label: 'an AWS access key id', test: (v) => /^(AKIA|ASIA)[0-9A-Z]{16}$/.test(v) },
  { label: 'an Anthropic API key', test: (v) => /^sk-ant-[A-Za-z0-9_-]{20,}$/.test(v) },
  { label: 'an OpenAI API key', test: (v) => /^sk-(proj-)?[A-Za-z0-9_-]{20,}$/.test(v) },
  { label: 'a private key', test: (v) => /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(v) },
  {
    label: 'a database URL with credentials',
    test: (v) =>
      /^(postgres(ql)?|mysql|mongodb(\+srv)?|redis|rediss):\/\/[^:/\s]+:[^@\s]+@/.test(v),
  },
  {
    label: 'a Supabase service_role JWT',
    test: (v) => /^eyJ/.test(v) && decodeJwtPayload(v)?.role === 'service_role',
  },
];

/** Value shapes that are public by design even if the name looks secret. */
const PUBLIC_VALUE = /^(pk_(live|test)_|sb_publishable_|phc_|pk\.)/;

export interface EnvClassification {
  severity: Severity;
  reason: string;
}

/**
 * Classify a NEXT_PUBLIC_ variable. Returns `null` when it looks safe.
 * `value` is optional (code references don't have one).
 */
export function classifyPublicEnv(
  name: string,
  value: string | undefined,
  allowlist: readonly string[] = [],
): EnvClassification | null {
  if (!name.startsWith(PREFIX)) return null;
  const rest = name.slice(PREFIX.length);
  const cleanValue = value?.trim();

  if (cleanValue) {
    const signal = SECRET_VALUES.find((s) => s.test(cleanValue));
    if (signal) return { severity: 'critical', reason: `its value looks like ${signal.label}` };
  }
  if (allowlist.includes(name)) return null;
  if (cleanValue && PUBLIC_VALUE.test(cleanValue)) return null;

  const isKnownPublic = KNOWN_PUBLIC_SUFFIXES.some((s) => rest === s || rest.endsWith(`_${s}`));
  if (isKnownPublic) return null;

  const phrase = SECRET_PHRASES.find(
    (p) => rest === p || rest.endsWith(`_${p}`) || rest.includes(`${p}_`),
  );
  if (phrase) return { severity: 'high', reason: `its name suggests a credential (${phrase})` };
  const word = rest.split('_').find((w) => SECRET_WORDS.has(w));
  if (word) return { severity: 'high', reason: `its name suggests a secret (${word})` };
  return null;
}

function parseEnvLine(line: string): { name: string; value: string } | null {
  const match = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);
  if (!match?.[1]) return null;
  let value = (match[2] ?? '').trim();
  const quoted = /^(['"`])(.*)\1$/.exec(value);
  if (quoted) value = quoted[2] ?? '';
  else value = value.replace(/\s+#.*$/, '');
  return { name: match[1], value };
}

/**
 * Rename patch for one variable. The value is never printed. `taken` holds the names already
 * defined in env files, so the patch never silently overwrites an existing variable.
 */
export function suggestRename(name: string, taken: ReadonlySet<string> = new Set()): string {
  const renamed = name.slice(PREFIX.length);
  if (!renamed || renamed.startsWith(PREFIX)) {
    return `Pick a descriptive server-only name for ${name} (without the ${PREFIX} prefix).`;
  }
  if (taken.has(renamed)) {
    return `${renamed} is already defined in your env files: remove ${name}, or merge the two values, then read ${renamed} in server code.`;
  }
  if (SECRET_WORDS.has(renamed)) {
    return `Pick a descriptive server-only name, e.g. SERVICE_${renamed}, instead of the generic ${renamed}:\n- ${name}\n+ SERVICE_${renamed}`;
  }
  return `- ${name}\n+ ${renamed}`;
}

const FIX =
  'Remove the NEXT_PUBLIC_ prefix and read the variable only in server code (route handlers, server actions, server components). NEXT_PUBLIC_ values are inlined into the client JavaScript bundle at build time. Rotate the secret if it was ever deployed.';

export const publicEnvSecret: Rule = {
  id: 'NA002',
  name: 'public-env-secret',
  title: 'Secret exposed through a NEXT_PUBLIC_ environment variable',
  severity: 'high',
  description:
    'Next.js inlines every NEXT_PUBLIC_* environment variable into the JavaScript sent to browsers. A secret (API key, token, password, service-role key, database URL) with that prefix is readable by anyone who loads the site.',
  fix: FIX,
  run(ctx) {
    const findings: RawFinding[] = [];
    const allowlist = ctx.config.publicEnvAllowlist;
    const taken = new Set<string>();
    for (const rel of ctx.envFiles) {
      for (const line of (ctx.readText(rel) ?? '').split(/\r?\n/)) {
        const entry = parseEnvLine(line);
        if (entry) taken.add(entry.name);
      }
    }

    for (const rel of ctx.envFiles) {
      const text = ctx.readText(rel);
      if (!text) continue;
      text.split(/\r?\n/).forEach((line, index) => {
        const entry = parseEnvLine(line);
        if (!entry) return;
        const verdict = classifyPublicEnv(entry.name, entry.value, allowlist);
        if (!verdict) return;
        findings.push({
          file: rel,
          line: index + 1,
          column: line.indexOf(entry.name) + 1,
          severity: verdict.severity,
          message: `\`${entry.name}\` is exposed to the browser but ${verdict.reason}`,
          suggestion: suggestRename(entry.name, taken),
        });
      });
    }

    for (const rel of ctx.sourceFiles) {
      const text = ctx.readText(rel);
      if (!text || !text.includes(PREFIX)) continue;
      const file = ctx.parse(rel);
      if (!file) continue;
      const seen = new Set<string>();
      const report = (name: string, node: Parameters<typeof lineOf>[0]): void => {
        if (seen.has(name)) return;
        const verdict = classifyPublicEnv(name, undefined, allowlist);
        if (!verdict) return;
        seen.add(name);
        findings.push({
          file: rel,
          line: lineOf(node),
          column: columnOf(node),
          severity: verdict.severity,
          message: `\`${name}\` is referenced in code and inlined into the client bundle, but ${verdict.reason}`,
          suggestion: suggestRename(name, taken),
        });
      };
      walk(file.ast.program, (node) => {
        // process.env.NEXT_PUBLIC_X / process.env['NEXT_PUBLIC_X']
        if (
          (node.type === 'MemberExpression' || node.type === 'OptionalMemberExpression') &&
          node.object.type === 'MemberExpression' &&
          node.object.object.type === 'Identifier' &&
          node.object.object.name === 'process' &&
          keyName(node.object.property, node.object.computed) === 'env'
        ) {
          const name = keyName(node.property, node.computed);
          if (name?.startsWith(PREFIX)) report(name, node);
        }
        // const { NEXT_PUBLIC_X } = process.env
        if (
          node.type === 'VariableDeclarator' &&
          node.id.type === 'ObjectPattern' &&
          node.init?.type === 'MemberExpression' &&
          node.init.object.type === 'Identifier' &&
          node.init.object.name === 'process' &&
          keyName(node.init.property, node.init.computed) === 'env'
        ) {
          for (const prop of node.id.properties) {
            if (prop.type !== 'ObjectProperty') continue;
            const name = keyName(prop.key, prop.computed);
            if (name?.startsWith(PREFIX)) report(name, prop);
          }
        }
      });
    }
    return findings;
  },
};

import { describe, expect, it } from 'vitest';
import { audit } from '../../src/audit.js';
import { classifyPublicEnv } from '../../src/rules/na002-public-env-secret.js';
import { findingsFor, fixture } from '../helpers.js';

const RULE = 'NA002';

// Secret-shaped values are assembled at runtime so this file never contains a literal token.
const stripeLive = ['sk', 'live', 'a1B2c3D4e5F6g7H8i9J0k1L2'].join('_');
const githubPat = ['ghp', 'A'.repeat(36)].join('_');
const b64url = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
const serviceRoleJwt = `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url({ iss: 'supabase', role: 'service_role' })}.c2lnbmF0dXJl`;
const anonJwt = `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url({ iss: 'supabase', role: 'anon' })}.c2lnbmF0dXJl`;

describe('NA002 public-env-secret', () => {
  it('flags secrets in .env files and code of the vulnerable fixture', async () => {
    const result = await audit(fixture('vulnerable-app'));
    const findings = result.findings.filter((f) => f.ruleId === RULE);
    expect(findings.map((f) => `${f.severity} ${f.file}:${f.line}`)).toEqual([
      'critical .env.local:10',
      'high .env.local:8',
      'high .env.local:9',
      'high lib/analytics.ts:5',
    ]);
    expect(findings[0]?.message).toContain('NEXT_PUBLIC_DATABASE_URL');
    expect(findings[0]?.message).toContain('database URL with credentials');
    expect(findings[3]?.message).toContain('NEXT_PUBLIC_ANALYTICS_ADMIN_TOKEN');
  });

  it('never prints the secret value itself', async () => {
    const findings = await findingsFor(RULE, { '.env': `NEXT_PUBLIC_STRIPE_KEY=${stripeLive}` });
    expect(findings).toHaveLength(1);
    expect(JSON.stringify(findings)).not.toContain(stripeLive);
  });

  it('reports nothing for the clean fixture', async () => {
    const result = await audit(fixture('clean-app'));
    expect(result.findings.filter((f) => f.ruleId === RULE)).toEqual([]);
  });

  it.each([
    'NEXT_PUBLIC_SUPABASE_ANON_KEY',
    'NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY',
    'NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY',
    'NEXT_PUBLIC_RECAPTCHA_SITE_KEY',
    'NEXT_PUBLIC_TURNSTILE_SITE_KEY',
    'NEXT_PUBLIC_FIREBASE_API_KEY',
    'NEXT_PUBLIC_ALGOLIA_SEARCH_API_KEY',
    'NEXT_PUBLIC_POSTHOG_KEY',
    'NEXT_PUBLIC_MAPBOX_ACCESS_TOKEN',
    'NEXT_PUBLIC_VAPID_PUBLIC_KEY',
    'NEXT_PUBLIC_SITE_URL',
    'NEXT_PUBLIC_SENTRY_DSN',
    'NEXT_PUBLIC_KEYCLOAK_URL',
  ])('treats %s as public', (name) => {
    expect(classifyPublicEnv(name, undefined)).toBeNull();
  });

  it.each([
    ['NEXT_PUBLIC_STRIPE_SECRET_KEY', 'SECRET'],
    ['NEXT_PUBLIC_OPENAI_API_KEY', 'KEY'],
    ['NEXT_PUBLIC_GITHUB_TOKEN', 'TOKEN'],
    ['NEXT_PUBLIC_ADMIN_PASSWORD', 'PASSWORD'],
    ['NEXT_PUBLIC_JWT_PRIVATE_KEY', 'PRIVATE'],
    ['NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY', 'SERVICE_ROLE'],
    ['NEXT_PUBLIC_DATABASE_URL', 'DATABASE_URL'],
    ['NEXT_PUBLIC_SENTRY_AUTH_TOKEN', 'TOKEN'],
  ])('flags %s by name', (name, word) => {
    const verdict = classifyPublicEnv(name, undefined);
    expect(verdict?.severity).toBe('high');
    expect(verdict?.reason).toContain(word);
  });

  it('escalates to critical when the value is secret-shaped, even for allowlisted names', () => {
    expect(classifyPublicEnv('NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY', stripeLive)?.severity).toBe(
      'critical',
    );
    expect(classifyPublicEnv('NEXT_PUBLIC_SUPABASE_ANON_KEY', serviceRoleJwt)?.reason).toContain(
      'service_role',
    );
    expect(classifyPublicEnv('NEXT_PUBLIC_BUILD_ID', githubPat)?.reason).toContain('GitHub token');
    expect(
      classifyPublicEnv('NEXT_PUBLIC_KEY', '-----BEGIN RSA PRIVATE KEY-----\nabc')?.severity,
    ).toBe('critical');
  });

  it('accepts publishable values and anon JWTs', () => {
    expect(classifyPublicEnv('NEXT_PUBLIC_STRIPE_KEY', 'pk_live_abc123')).toBeNull();
    expect(classifyPublicEnv('NEXT_PUBLIC_SUPABASE_ANON_KEY', anonJwt)).toBeNull();
  });

  it('ignores non-public variables', () => {
    expect(classifyPublicEnv('STRIPE_SECRET_KEY', stripeLive)).toBeNull();
  });

  it('parses quoted values, export prefixes and comments in .env files', async () => {
    const findings = await findingsFor(RULE, {
      '.env.production': [
        '# NEXT_PUBLIC_SECRET=commented out',
        `export NEXT_PUBLIC_SB_KEY="${serviceRoleJwt}"`,
        `NEXT_PUBLIC_DB='mysql://root:hunter2@db:3306/app'`,
        'NEXT_PUBLIC_STRIPE_KEY=pk_test_123 # publishable',
      ].join('\n'),
    });
    expect(findings.map((f) => `${f.severity}:${f.line}`)).toEqual(['critical:2', 'critical:3']);
  });

  it('detects destructured and bracket access in code, once per file and name', async () => {
    const findings = await findingsFor(RULE, {
      'lib/a.ts': `const { NEXT_PUBLIC_API_SECRET } = process.env;
const again = process.env['NEXT_PUBLIC_API_SECRET'];
const other = process.env.NEXT_PUBLIC_HMAC_KEY;`,
    });
    expect(findings.map((f) => f.line)).toEqual([1, 3]);
  });

  it('supports publicEnvAllowlist and inline suppression', async () => {
    const files = {
      '.env': 'NEXT_PUBLIC_MAPTILER_KEY=abc\n# nextaudit-ignore NA002\nNEXT_PUBLIC_DEMO_TOKEN=demo',
    };
    expect(await findingsFor(RULE, files)).toHaveLength(1);
    expect(
      await findingsFor(RULE, files, { publicEnvAllowlist: ['NEXT_PUBLIC_MAPTILER_KEY'] }),
    ).toEqual([]);
  });
});

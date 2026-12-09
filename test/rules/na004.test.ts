import { describe, expect, it } from 'vitest';
import { audit } from '../../src/audit.js';
import { findingsFor, fixture } from '../helpers.js';

const RULE = 'NA004';
const PKG = JSON.stringify({ dependencies: { next: '15.5.29' } }, null, 2);

const ALL_HEADERS = `[
  { key: 'Content-Security-Policy', value: "default-src 'self'; frame-ancestors 'none'" },
  { key: 'Strict-Transport-Security', value: 'max-age=63072000' },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'Referrer-Policy', value: 'no-referrer' },
]`;

describe('NA004 missing-security-headers', () => {
  it('reports the headers missing from the vulnerable fixture', async () => {
    const result = await audit(fixture('vulnerable-app'));
    const findings = result.findings.filter((f) => f.ruleId === RULE);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ file: 'next.config.js', line: 5, severity: 'medium' });
    expect(findings[0]?.message).toBe(
      'headers() in next.config.js does not set: Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, Referrer-Policy',
    );
  });

  it('reports nothing for the clean fixture', async () => {
    const result = await audit(fixture('clean-app'));
    expect(result.findings.filter((f) => f.ruleId === RULE)).toEqual([]);
  });

  it('reports a config without headers()', async () => {
    const findings = await findingsFor(RULE, {
      'package.json': PKG,
      'next.config.mjs': 'export default { reactStrictMode: true };',
    });
    expect(findings[0]?.message).toMatch(
      /has no headers\(\) config; missing: Content-Security-Policy, X-Frame-Options/,
    );
  });

  it('reports a Next.js project with no next.config at package.json', async () => {
    const findings = await findingsFor(RULE, { 'package.json': PKG });
    expect(findings[0]).toMatchObject({ file: 'package.json', line: 3 });
  });

  it('ignores directories that are not Next.js projects', async () => {
    expect(await findingsFor(RULE, { 'package.json': '{"name":"lib"}' })).toEqual([]);
  });

  it('accepts CSP frame-ancestors instead of X-Frame-Options', async () => {
    const findings = await findingsFor(RULE, {
      'package.json': PKG,
      'next.config.js': `module.exports = { async headers() { return [{ source: '/(.*)', headers: ${ALL_HEADERS} }]; } };`,
    });
    expect(findings).toEqual([]);
  });

  it('follows headers defined in an imported module', async () => {
    const findings = await findingsFor(RULE, {
      'package.json': PKG,
      'config/security-headers.mjs': `export const securityHeaders = ${ALL_HEADERS};`,
      'next.config.mjs': `import { securityHeaders } from './config/security-headers.mjs';
export default { headers: async () => [{ source: '/(.*)', headers: securityHeaders }] };`,
    });
    expect(findings).toEqual([]);
  });

  it('accepts headers set in middleware (nonce-based CSP)', async () => {
    const findings = await findingsFor(RULE, {
      'package.json': PKG,
      'next.config.js': 'module.exports = {};',
      'middleware.ts': `export function middleware() {
  const res = NextResponse.next();
  res.headers.set('Content-Security-Policy', \`script-src 'nonce-\${nonce}'; frame-ancestors 'none'\`);
  res.headers.set('Strict-Transport-Security', 'max-age=63072000');
  res.headers.set('X-Content-Type-Options', 'nosniff');
  res.headers.set('Referrer-Policy', 'same-origin');
  return res;
}`,
    });
    expect(findings).toEqual([]);
  });

  it('accepts headers from vercel.json and header packages', async () => {
    expect(
      await findingsFor(RULE, {
        'package.json': PKG,
        'vercel.json': JSON.stringify({
          headers: [
            {
              source: '/(.*)',
              headers: [
                { key: 'Content-Security-Policy', value: "frame-ancestors 'none'" },
                { key: 'Strict-Transport-Security', value: 'max-age=1' },
                { key: 'X-Content-Type-Options', value: 'nosniff' },
                { key: 'Referrer-Policy', value: 'no-referrer' },
              ],
            },
          ],
        }),
      }),
    ).toEqual([]);
    expect(
      await findingsFor(RULE, {
        'package.json': PKG,
        'next.config.js': `const { createSecureHeaders } = require('next-secure-headers');
module.exports = { async headers() { return [{ source: '/(.*)', headers: createSecureHeaders() }]; } };`,
      }),
    ).toEqual([]);
  });

  it('can be disabled in config', async () => {
    expect(await findingsFor(RULE, { 'package.json': PKG }, { rules: { NA004: 'off' } })).toEqual(
      [],
    );
  });
});

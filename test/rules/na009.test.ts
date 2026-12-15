import { describe, expect, it } from 'vitest';
import { audit } from '../../src/audit.js';
import { findingsFor, fixture } from '../helpers.js';

const RULE = 'NA009';
const PKG = JSON.stringify({ dependencies: { next: '15.5.29' } });
const check = (config: string, file = 'next.config.mjs') =>
  findingsFor(RULE, { 'package.json': PKG, [file]: config });

describe('NA009 unsafe-remote-images', () => {
  it('flags the vulnerable fixture and not the clean one', async () => {
    const bad = await audit(fixture('vulnerable-app'));
    const found = bad.findings.filter((f) => f.ruleId === RULE);
    expect(found.map((f) => `${f.severity} ${f.file}:${f.line}`)).toEqual([
      'medium next.config.js:5',
    ]);
    expect(found[0]?.message).toBe(
      "images.remotePatterns allows any host (hostname: '**') in next.config.js",
    );
    const good = await audit(fixture('clean-app'));
    expect(good.findings.filter((f) => f.ruleId === RULE)).toEqual([]);
  });

  it.each([
    ['a ** hostname', "export default { images: { remotePatterns: [{ hostname: '**' }] } };"],
    [
      'a ** hostname with protocol',
      "export default { images: { remotePatterns: [{ protocol: 'https', hostname: '**' }] } };",
    ],
    ['a TLD wildcard', "export default { images: { remotePatterns: [{ hostname: '**.com' }] } };"],
    ['a quoted key', 'export default { images: { remotePatterns: [{ \'hostname\': "**" }] } };'],
    ['a template literal', 'export default { images: { remotePatterns: [{ hostname: `**` }] } };'],
    [
      'a ** hostname among valid ones',
      "export default { images: { remotePatterns: [{ hostname: 'cdn.example.com' }, { hostname: '**' }] } };",
    ],
    [
      'a config bound to a const',
      "const nextConfig = { images: { remotePatterns: [{ hostname: '**' }] } };\nexport default nextConfig;",
    ],
    [
      'an images object in a separate const',
      "const images = { remotePatterns: [{ hostname: '**' }] };\nexport default { images };",
    ],
    [
      'a remotePatterns array in a separate const',
      "const remotePatterns = [{ hostname: '**' }];\nexport default { images: { remotePatterns } };",
    ],
    [
      'a pattern const',
      "const any = { hostname: '**' };\nexport default { images: { remotePatterns: [any] } };",
    ],
    [
      'a hostname const',
      "const HOST = '**';\nexport default { images: { remotePatterns: [{ hostname: HOST }] } };",
    ],
    [
      'a wrapped config',
      "import w from 'x';\nexport default w({ images: { remotePatterns: [{ hostname: '**' }] } });",
    ],
    [
      'a TypeScript satisfies config',
      "export default { images: { remotePatterns: [{ hostname: '**' }] } } satisfies NextConfig;",
    ],
  ])('reports %s', async (_name, config) => {
    const findings = await check(config);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ ruleId: RULE, severity: 'medium' });
  });

  it('reports wildcards in images.domains as a low-severity misconfiguration', async () => {
    const findings = await check("export default { images: { domains: ['example.com', '*'] } };");
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: 'low' });
    expect(findings[0]?.message).toContain("wildcard '*'");
    expect(findings[0]?.message).toContain('matches domains exactly');
    expect(findings[0]?.fix).toContain('remotePatterns');
  });

  it('reports each offending entry separately with its location', async () => {
    const findings = await check(
      [
        'export default {',
        '  images: {',
        "    remotePatterns: [{ hostname: '**' }],",
        "    domains: ['**'],",
        '  },',
        '};',
      ].join('\n'),
    );
    expect(findings.map((f) => f.line)).toEqual([3, 4]);
    expect(findings[1]?.message).toContain("images.domains contains the wildcard '**'");
  });

  it('works in next.config.ts and CommonJS configs', async () => {
    expect(
      await check(
        "import type { NextConfig } from 'next';\nconst c: NextConfig = { images: { remotePatterns: [{ hostname: '**' }] } };\nexport default c;",
        'next.config.ts',
      ),
    ).toHaveLength(1);
    expect(
      await check(
        "module.exports = { images: { remotePatterns: [{ hostname: '**' }] } };",
        'next.config.js',
      ),
    ).toHaveLength(1);
  });

  it.each([
    [
      'exact hostnames',
      "export default { images: { remotePatterns: [{ hostname: 'cdn.example.com' }] } };",
    ],
    [
      'a subdomain wildcard under a real domain',
      "export default { images: { remotePatterns: [{ hostname: '**.example.com' }, { hostname: '*.cdn.example.com' }] } };",
    ],
    [
      'exact domains',
      "export default { images: { domains: ['example.com', 'images.example.org'] } };",
    ],
    [
      'a single-label * hostname',
      "export default { images: { remotePatterns: [{ hostname: '*' }] } };",
    ],
    [
      'a wildcard under a real domain in domains',
      "export default { images: { domains: ['*.example.com'] } };",
    ],
    [
      'a dedicated suffix',
      "export default { images: { remotePatterns: [{ hostname: '**.mysite.vercel.app' }] } };",
    ],
    [
      'experimental.images',
      "export default { experimental: { images: { remotePatterns: [{ hostname: '**' }] } } };",
    ],
    ['an images key in unrelated data', "export default { env: { images: { hostname: '**' } } };"],
    ['no images config', 'export default { reactStrictMode: true };'],
    ['an empty remotePatterns', 'export default { images: { remotePatterns: [] } };'],
    [
      'a dynamic hostname',
      'export default { images: { remotePatterns: [{ hostname: process.env.IMG_HOST }] } };',
    ],
    ['an unrelated ** string', "export default { env: { GLOB: '**' } };"],
    [
      'a hostname key outside images',
      "export default { async redirects() { return [{ source: '/a', has: [{ type: 'host', value: '**' }], destination: '/b', permanent: true }]; } };",
    ],
    [
      'images.loader custom',
      "export default { images: { loader: 'custom', loaderFile: './loader.ts' } };",
    ],
  ])('does not report %s', async (_name, config) => {
    expect(await check(config)).toEqual([]);
  });

  it('ignores projects without a next.config', async () => {
    expect(await findingsFor(RULE, { 'package.json': PKG })).toEqual([]);
  });

  it('honours rule settings and inline suppressions', async () => {
    const files = {
      'package.json': PKG,
      'next.config.mjs': "export default { images: { remotePatterns: [{ hostname: '**' }] } };",
    };
    expect(await findingsFor(RULE, files, { rules: { NA009: 'off' } })).toEqual([]);
    const high = await findingsFor(RULE, files, { rules: { 'unsafe-remote-images': 'high' } });
    expect(high[0]?.severity).toBe('high');
    const ignored = await findingsFor(RULE, {
      ...files,
      'next.config.mjs':
        "export default {\n  images: {\n    // nextaudit-ignore NA009\n    remotePatterns: [{ hostname: '**' }],\n  },\n};",
    });
    expect(ignored).toEqual([]);
  });
});

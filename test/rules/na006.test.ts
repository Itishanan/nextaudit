import { describe, expect, it } from 'vitest';
import { audit } from '../../src/audit.js';
import {
  ADVISORIES,
  advisoriesFor,
  minimumSafeVersion,
  toSemverRange,
} from '../../src/rules/na006-vulnerable-next-version.js';
import { findingsFor, fixture } from '../helpers.js';

const RULE = 'NA006';
const MIDDLEWARE_BYPASS = 'GHSA-f82v-jwr5-mffw'; // CVE-2025-29927
const pkg = (next: string) => JSON.stringify({ dependencies: { next } }, null, 2);

describe('advisory data', () => {
  it('ships reviewed GitHub advisories with valid ranges', () => {
    expect(ADVISORIES.length).toBeGreaterThan(20);
    for (const a of ADVISORIES) {
      expect(a.ghsa).toMatch(/^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/);
      if (a.cve) expect(a.cve).toMatch(/^CVE-\d{4}-\d{4,}$/);
      expect(['critical', 'high', 'medium', 'low']).toContain(a.severity);
      expect(a.url).toBe(`https://github.com/advisories/${a.ghsa}`);
    }
  });

  it('contains CVE-2025-29927 with the published fixed versions', () => {
    const bypass = ADVISORIES.find((a) => a.ghsa === MIDDLEWARE_BYPASS);
    expect(bypass?.cve).toBe('CVE-2025-29927');
    expect(bypass?.severity).toBe('critical');
    expect(bypass?.vulnerable.map((v) => v.patched).sort()).toEqual([
      '12.3.5',
      '13.5.9',
      '14.2.25',
      '15.2.3',
    ]);
  });

  it('converts GitHub ranges to semver ranges', () => {
    expect(toSemverRange('>= 13.0.0, < 13.5.9')).toBe('>=13.0.0 <13.5.9');
    expect(toSemverRange('= 12.3.5')).toBe('=12.3.5');
    expect(toSemverRange('<= 15.5.28')).toBe('<=15.5.28');
  });
});

describe('advisoriesFor', () => {
  const ids = (v: string) => advisoriesFor(v).map((a) => a.ghsa);

  it.each([
    ['12.3.4', true],
    ['12.3.5', false],
    ['13.5.8', true],
    ['13.5.9', false],
    ['14.2.24', true],
    ['14.2.25', false],
    ['15.2.2', true],
    ['15.2.3', false],
  ])('next@%s affected by the middleware bypass: %s', (version, affected) => {
    expect(ids(version).includes(MIDDLEWARE_BYPASS)).toBe(affected);
  });

  it('handles exact-version ranges (GHSA-223j-4rm8-mrmf affects only the fix releases)', () => {
    expect(ids('14.2.25')).toContain('GHSA-223j-4rm8-mrmf');
    expect(ids('14.2.26')).not.toContain('GHSA-223j-4rm8-mrmf');
  });

  it('sorts by severity, most severe first', () => {
    const severities = advisoriesFor('14.1.0').map((a) => a.severity);
    const rank = { critical: 4, high: 3, medium: 2, low: 1 };
    expect(severities.map((s) => rank[s])).toEqual(
      [...severities.map((s) => rank[s])].sort((a, b) => b - a),
    );
  });

  it('suggests a minimum safe version that is itself unaffected', () => {
    const safe = minimumSafeVersion('14.1.0');
    expect(safe).not.toBeNull();
    expect(advisoriesFor(safe as string)).toEqual([]);
  });
});

describe('NA006 vulnerable-next-version', () => {
  it('flags the vulnerable fixture (next 14.1.0)', async () => {
    const result = await audit(fixture('vulnerable-app'));
    const findings = result.findings.filter((f) => f.ruleId === RULE);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ file: 'package.json', line: 8, severity: 'critical' });
    expect(findings[0]?.message).toMatch(
      /^next@14\.1\.0 \(package\.json\) is affected by \d+ known advisories/,
    );
    expect(findings[0]?.fix).toMatch(/^Upgrade next to \d+\.\d+\.\d+ or later/);
    expect(result.nextVersion).toBe('14.1.0');
  });

  it('reports nothing for the clean fixture', async () => {
    const result = await audit(fixture('clean-app'));
    expect(result.findings.filter((f) => f.ruleId === RULE)).toEqual([]);
  });

  it('prefers the installed version over the declared range', async () => {
    const findings = await findingsFor(RULE, {
      'package.json': pkg('^14.0.0'),
      'node_modules/next/package.json': JSON.stringify({ name: 'next', version: '14.2.20' }),
    });
    expect(findings[0]?.message).toContain('next@14.2.20 (installed)');
  });

  it('reads package-lock.json, pnpm-lock.yaml and yarn.lock', async () => {
    const npm = await findingsFor(RULE, {
      'package.json': pkg('^15.0.0'),
      'package-lock.json': JSON.stringify({
        packages: { 'node_modules/next': { version: '15.1.0' } },
      }),
    });
    expect(npm[0]?.message).toContain('next@15.1.0 (package-lock.json)');

    const pnpm = await findingsFor(RULE, {
      'package.json': pkg('^15.0.0'),
      'pnpm-lock.yaml': `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      next:
        specifier: ^15.0.0
        version: 15.2.0(react-dom@19.0.0(react@19.0.0))(react@19.0.0)
`,
    });
    expect(pnpm[0]?.message).toContain('next@15.2.0 (pnpm-lock.yaml)');

    const yarn = await findingsFor(RULE, {
      'package.json': pkg('^13.0.0'),
      'yarn.lock': `"next@^13.0.0":\n  version "13.5.6"\n  resolved "https://registry.yarnpkg.com/next/-/next-13.5.6.tgz"\n`,
    });
    expect(yarn[0]?.message).toContain('next@13.5.6 (yarn.lock)');
  });

  it('falls back to the lowest version a declared range allows, and says so', async () => {
    const findings = await findingsFor(RULE, { 'package.json': pkg('^14.1.0') });
    expect(findings[0]?.message).toContain('lowest version allowed by "^14.1.0"');
  });

  it('ignores projects without next and non-semver specifiers', async () => {
    expect(await findingsFor(RULE, { 'package.json': '{}' })).toEqual([]);
    expect(await findingsFor(RULE, { 'package.json': pkg('canary') })).toEqual([]);
    expect(await findingsFor(RULE, { 'package.json': pkg('workspace:*') })).toEqual([]);
  });
});

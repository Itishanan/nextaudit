import { readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import Ajv from 'ajv-draft-04';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { main } from '../src/cli-main.js';
import { rules } from '../src/rules/index.js';
import { fixture, makeProject } from './helpers.js';

const VULNERABLE = fixture('vulnerable-app');
const CLEAN = fixture('clean-app');

let stdout = '';
let stderr = '';

beforeEach(() => {
  stdout = '';
  stderr = '';
  vi.spyOn(process.stdout, 'write').mockImplementation((chunk: string | Uint8Array) => {
    stdout += String(chunk);
    return true;
  });
  vi.spyOn(process.stderr, 'write').mockImplementation((chunk: string | Uint8Array) => {
    stderr += String(chunk);
    return true;
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('cli', () => {
  it('prints version and help', async () => {
    expect(await main(['--version'])).toBe(0);
    expect(stdout).toMatch(/^\d+\.\d+\.\d+\n$/);
    stdout = '';
    expect(await main(['--help'])).toBe(0);
    expect(stdout).toContain('Usage');
    expect(stdout).toContain('--fail-on');
  });

  it('lists all rules', async () => {
    expect(await main(['--list-rules', '--no-color'])).toBe(0);
    for (const rule of rules) expect(stdout).toContain(rule.id);
    expect(rules.map((r) => r.id)).toEqual([
      'NA001',
      'NA002',
      'NA003',
      'NA004',
      'NA005',
      'NA006',
      'NA007',
      'NA008',
      'NA009',
      'NA010',
      'NA011',
      'NA012',
      'NA013',
      'NA014',
    ]);
  });

  it('exits 1 on the vulnerable fixture and prints a readable report', async () => {
    expect(await main([VULNERABLE, '--no-color'])).toBe(1);
    expect(stdout).toContain('app/actions.ts');
    expect(stdout).toContain('NA001');
    expect(stdout).toContain('How to fix');
    expect(stdout).toMatch(/✖ 26 issues \(2 critical, 15 high, 8 medium, 1 low\)/);
    expect(stdout).not.toContain('\u001b[');
  });

  it('exits 0 on the clean fixture', async () => {
    expect(await main([CLEAN, '--no-color'])).toBe(0);
    expect(stdout).toContain('✔ No issues found');
  });

  it('honours --fail-on', async () => {
    expect(await main([VULNERABLE, '--fail-on', 'none', '--json'])).toBe(0);
    expect(await main([VULNERABLE, '--fail-on', 'critical', '--json'])).toBe(1);
    const mediumOnly = makeProject({
      'package.json': JSON.stringify({ dependencies: { next: '16.5.1' } }),
    });
    expect(await main([mediumOnly, '--json'])).toBe(0); // NA004 is medium, default threshold high
    expect(await main([mediumOnly, '--json', '--fail-on', 'medium'])).toBe(1);
  });

  it('emits JSON with a summary', async () => {
    await main([VULNERABLE, '--json']);
    const report = JSON.parse(stdout);
    expect(report.tool).toBe('nextaudit');
    expect(report.summary).toMatchObject({ total: 26, critical: 2, high: 15, medium: 8, low: 1 });
    expect(report.findings[0]).toEqual(
      expect.objectContaining({
        ruleId: expect.stringMatching(/^NA00\d$/),
        file: expect.any(String),
        line: expect.any(Number),
        fix: expect.any(String),
        docsUrl: expect.stringMatching(/docs\/rules\/NA00\d\.md$/),
      }),
    );
  });

  it('emits SARIF 2.1.0 that validates against the official schema', async () => {
    await main([VULNERABLE, '--sarif']);
    const sarif = JSON.parse(stdout);
    const schema = JSON.parse(
      readFileSync(new URL('./schemas/sarif-schema-2.1.0.json', import.meta.url), 'utf8'),
    );
    const ajv = new Ajv({ strict: false, validateFormats: false, allErrors: true });
    const validate = ajv.compile(schema);
    expect(validate(sarif), JSON.stringify(validate.errors, null, 2)).toBe(true);

    const run = sarif.runs[0];
    expect(sarif.version).toBe('2.1.0');
    expect(run.tool.driver.name).toBe('nextaudit');
    expect(run.tool.driver.rules).toHaveLength(rules.length);
    expect(run.results).toHaveLength(26);
    for (const result of run.results) {
      expect(run.tool.driver.rules[result.ruleIndex].id).toBe(result.ruleId);
      expect(['error', 'warning', 'note']).toContain(result.level);
      expect(Number(result.properties['security-severity'])).toBeGreaterThan(0);
    }
    // URIs are relative to the working directory so GitHub can map them to the repository.
    const prefix = relative(process.cwd(), VULNERABLE).split('\\').join('/');
    expect(
      run.results[0].locations[0].physicalLocation.artifactLocation.uri.startsWith(`${prefix}/`),
    ).toBe(true);
  });

  it('writes the report to --output', async () => {
    const dir = makeProject({});
    const out = join(dir, 'report.sarif');
    expect(await main([VULNERABLE, '--sarif', '-o', out])).toBe(1);
    expect(JSON.parse(readFileSync(out, 'utf8')).version).toBe('2.1.0');
    expect(stderr).toContain('26 finding(s) written to');
  });

  it('applies nextaudit.config.json from the project', async () => {
    const root = makeProject({
      'package.json': JSON.stringify({ dependencies: { next: '14.1.0' } }),
      'nextaudit.config.json': JSON.stringify({
        rules: { NA006: 'off', 'missing-security-headers': 'off' },
        ignore: ['legacy/**'],
        failOn: 'medium',
      }),
      'legacy/actions.ts': "'use server';\nexport async function a() { await db.x.delete({}); }",
      'components/A.tsx':
        'export const A = ({ h }) => <div dangerouslySetInnerHTML={{ __html: h }} />;',
    });
    await main([root, '--json']);
    const report = JSON.parse(stdout);
    expect(report.findings.map((f: { ruleId: string }) => f.ruleId)).toEqual(['NA005']);
  });

  it('reports usage and config errors with exit code 2', async () => {
    expect(await main([VULNERABLE, '--fail-on', 'severe'])).toBe(2);
    expect(stderr).toContain('--fail-on must be one of');
    expect(await main([VULNERABLE, '--json', '--sarif'])).toBe(2);
    expect(await main(['/definitely/not/here'])).toBe(2);
    expect(await main([VULNERABLE, '--unknown-flag'])).toBe(2);
    const badConfig = makeProject({ 'nextaudit.config.json': '{ "rules": { "NA001": "warn" } }' });
    expect(await main([badConfig])).toBe(2);
    expect(stderr).toContain('rules.NA001 must be "off" or one of');
    const brokenJson = makeProject({ 'nextaudit.config.json': '{ nope' });
    expect(await main([brokenJson])).toBe(2);
    expect(stderr).toContain('invalid JSON');
  });

  it('warns about unknown rules in config and files that fail to parse', async () => {
    const root = makeProject({
      'nextaudit.config.json': JSON.stringify({ rules: { NA999: 'off' } }),
      'app/broken.ts': "'use server';\nexport async function (",
    });
    await main([root, '--json']);
    const report = JSON.parse(stdout);
    expect(report.warnings.join('\n')).toContain('unknown rule "NA999"');
  });
});

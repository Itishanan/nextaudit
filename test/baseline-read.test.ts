import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { audit } from '../src/audit.js';
import {
  BaselineError,
  applyBaseline,
  createBaseline,
  formatBaseline,
  readBaseline,
} from '../src/baseline.js';
import { main } from '../src/cli-main.js';
import { makeProject } from './helpers.js';
import { fingerprintFindings } from '../src/baseline.js';

const raw = (over: object) => ({
  ruleId: 'NA006',
  ruleName: 'x',
  severity: 'high' as const,
  message: 'next@15.0.0 (package.json) is affected by 2 known advisories',
  file: 'package.json',
  line: 1,
  column: 1,
  fix: '',
  docsUrl: '',
  ...over,
});

describe('fingerprint subjects', () => {
  it('NA006: same next version with different advisories matches; a different version is new', () => {
    const root = makeProject({ 'package.json': '{}' });
    const fp = (message: string) => fingerprintFindings(root, [raw({ message })]);
    expect(fp('next@15.0.0 (x) is affected by 5 known advisories')).toEqual(
      fp('next@15.0.0 (x) is affected by 2 known advisories'),
    );
    expect(fp('next@15.0.1 (x) is affected by 2 known advisories')).not.toEqual(
      fp('next@15.0.0 (x) is affected by 2 known advisories'),
    );
  });

  it('findings on unreadable files do not hide each other', () => {
    const root = makeProject({});
    const [a] = fingerprintFindings(root, [
      raw({ ruleId: 'NA001', file: 'gone.ts', line: 3, message: 'm' }),
    ]);
    const [b] = fingerprintFindings(root, [
      raw({ ruleId: 'NA001', file: 'gone.ts', line: 9, message: 'm' }),
    ]);
    expect(a?.slice(0, 32)).not.toBe(b?.slice(0, 32));
  });
});

const ACTION = `'use server';
export async function deleteUser(id: string) {
  await db.user.delete({ where: { id } });
}
`;
const NEW_ACTION = `
export async function dropTeam(id: string) {
  await db.team.delete({ where: { id } });
}
`;
const files = (action: string) => ({
  'package.json': JSON.stringify({ dependencies: { next: '15.1.0' } }),
  'app/actions.ts': action,
});

async function baselineFor(root: string) {
  const { findings } = await audit(root, { config: {} });
  const path = join(makeProject({}), 'base.json');
  writeFileSync(path, formatBaseline(createBaseline(root, findings)));
  return { findings, path };
}

describe('applyBaseline', () => {
  it('hides everything the baseline records', async () => {
    const root = makeProject(files(ACTION));
    const { findings, path } = await baselineFor(root);
    expect(findings.length).toBeGreaterThan(0);
    const res = applyBaseline(root, findings, readBaseline(path));
    expect(res).toMatchObject({ findings: [], baselined: findings.length, stale: 0 });
  });

  it('keeps a baselined finding hidden after it shifts lines, and reports only the new one', async () => {
    const root = makeProject(files(ACTION));
    const { path } = await baselineFor(root);
    const changed = makeProject(files(`// header\n// more\n${ACTION}${NEW_ACTION}`));
    const { findings } = await audit(changed, { config: {} });
    const res = applyBaseline(changed, findings, readBaseline(path));
    const na001 = res.findings.filter((f) => f.ruleId === 'NA001');
    expect(na001).toHaveLength(1);
    expect(na001[0]?.message).toContain('dropTeam');
    expect(res.baselined).toBeGreaterThan(0);
  });

  it('counts stale entries when a baselined finding was fixed', async () => {
    const root = makeProject(files(ACTION));
    const { path } = await baselineFor(root);
    const fixed = makeProject(files("'use server';\nexport const x = 1;\n"));
    const { findings } = await audit(fixed, { config: {} });
    const res = applyBaseline(fixed, findings, readBaseline(path));
    expect(res.stale).toBeGreaterThan(0);
  });

  it('treats identical findings as a multiset: a third copy is new when two are baselined', () => {
    const root = makeProject({ 'a.ts': 'x\nx\nx\n' });
    const f = (line: number) => ({
      ruleId: 'NA999',
      ruleName: 'demo',
      severity: 'low' as const,
      message: 'm',
      file: 'a.ts',
      line,
      column: 1,
      fix: '',
      docsUrl: '',
    });
    const base = createBaseline(root, [f(1), f(2)]);
    const res = applyBaseline(root, [f(1), f(2), f(3)], base);
    expect(res.findings.map((x) => x.line)).toEqual([3]);
    expect(res.baselined).toBe(2);
  });
});

describe('readBaseline', () => {
  const write = (content: string) => {
    const p = join(makeProject({}), 'b.json');
    writeFileSync(p, content);
    return p;
  };
  it('rejects missing, malformed and foreign files with a clear message', () => {
    expect(() => readBaseline('/nonexistent/b.json')).toThrow(BaselineError);
    expect(() => readBaseline(write('{nope'))).toThrow(/not valid JSON/);
    expect(() => readBaseline(write('[]'))).toThrow(/not a nextaudit baseline/);
    expect(() => readBaseline(write('null'))).toThrow(/not a nextaudit baseline/);
    expect(() => readBaseline(write('{"tool":"other","findings":[]}'))).toThrow(
      /not a nextaudit baseline/,
    );
    expect(() => readBaseline(write('{"tool":"nextaudit","version":9,"findings":[]}'))).toThrow(
      /unsupported version 9/,
    );
    expect(() => readBaseline(write('{"tool":"nextaudit","version":1,"findings":[{}]}'))).toThrow(
      /malformed fingerprint/,
    );
  });
});

describe('cli --baseline', () => {
  let stderr = '';
  let stdout = '';
  beforeEach(() => {
    stderr = '';
    stdout = '';
    vi.spyOn(process.stderr, 'write').mockImplementation((c: string | Uint8Array) => {
      stderr += String(c);
      return true;
    });
    vi.spyOn(process.stdout, 'write').mockImplementation((c: string | Uint8Array) => {
      stdout += String(c);
      return true;
    });
  });
  afterEach(() => vi.restoreAllMocks());

  it('exits 0 when every finding is baselined, and 1 once a new one appears', async () => {
    const root = makeProject(files(ACTION));
    const { path } = await baselineFor(root);
    expect(await main([root, '--baseline', path, '--no-color'])).toBe(0);
    expect(stderr).toContain('known finding(s) hidden by baseline');

    const changed = makeProject(files(ACTION + NEW_ACTION));
    expect(await main([changed, '--baseline', path, '--no-color'])).toBe(1);
    expect(stdout).toContain('dropTeam');
    expect(stdout).not.toContain('deleteUser');
  });

  it('reports the baselined count in --json and leaves it out without --baseline', async () => {
    const root = makeProject(files(ACTION));
    const { path, findings } = await baselineFor(root);
    await main([root, '--baseline', path, '--json']);
    const doc = JSON.parse(stdout);
    expect(doc.summary.total).toBe(0);
    expect(doc.summary.baselined).toBe(findings.length);
    stdout = '';
    await main([root, '--json', '--fail-on', 'none']);
    expect(JSON.parse(stdout).summary).not.toHaveProperty('baselined');
  });

  it('exits 2 for a missing or invalid baseline file and for conflicting flags', async () => {
    const root = makeProject(files(ACTION));
    expect(await main([root, '--baseline', '/nonexistent/b.json'])).toBe(2);
    expect(stderr).toContain('cannot read baseline');
    expect(await main([root, '--baseline', ''])).toBe(2);
    expect(await main([root, '--baseline', 'x.json', '--baseline-write'])).toBe(2);
    expect(stderr).toContain('cannot be combined with --baseline-write');
    expect(await main([root, '--baseline', 'x.json', '--baseline-file', 'y.json'])).toBe(2);
    expect(stderr).toContain('--baseline-file is for --baseline-write');
  });

  it('warns about stale entries', async () => {
    const root = makeProject(files(ACTION));
    const { path } = await baselineFor(root);
    const fixed = makeProject(files("'use server';\nexport const x = 1;\n"));
    await main([fixed, '--baseline', path, '--no-color']);
    expect(stderr).toMatch(/no longer match/);
  });

  it('fails fast on a bad baseline and hints when nothing matched (e.g. different scanned path)', async () => {
    const root = makeProject(files(ACTION));
    expect(await main([root, '--baseline', root])).toBe(2);
    expect(stderr).toContain('cannot read baseline');
    stderr = '';
    const other = makeProject({
      'package.json': JSON.stringify({ dependencies: { next: '15.1.0' } }),
      'src/app/actions.ts': ACTION,
    });
    const { path } = await baselineFor(other);
    const doc = JSON.parse(readFileSync(path, 'utf8'));
    doc.findings = doc.findings.filter((e: { ruleId: string }) => e.ruleId === 'NA001');
    writeFileSync(path, JSON.stringify(doc));
    const rootNa001Only = makeProject({
      'package.json': JSON.stringify({ dependencies: { next: '15.1.0' } }),
      'app/actions.ts': ACTION,
    });
    await main([rootNa001Only, '--baseline', path, '--no-color', '--fail-on', 'none']);
    expect(stderr).toMatch(/nothing matched/);
  });
});

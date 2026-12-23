import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { audit } from '../src/audit.js';
import { createBaseline, fingerprintFindings, formatBaseline } from '../src/baseline.js';
import { main } from '../src/cli-main.js';
import { fixture, makeProject } from './helpers.js';

const ACTION = `'use server';
export async function deleteUser(id: string) {
  await db.user.delete({ where: { id } });
}
`;

const files = (action: string) => ({
  'package.json': JSON.stringify({ dependencies: { next: '15.1.0' } }),
  'app/actions.ts': action,
});

async function fingerprintsOf(action: string, rule = 'NA001') {
  const root = makeProject(files(action));
  const { findings } = await audit(root, { config: {} });
  const mine = findings.filter((f) => f.ruleId === rule);
  return { root, findings: mine, fps: fingerprintFindings(root, mine) };
}

describe('baseline fingerprints', () => {
  it('are stable when unrelated code shifts the finding to another line', async () => {
    const a = await fingerprintsOf(ACTION);
    const b = await fingerprintsOf(
      `${ACTION.split('\n')[0]}\n// a comment\n\n${ACTION.split('\n').slice(1).join('\n')}`,
    );
    expect(a.fps.length).toBeGreaterThan(0);
    expect(b.findings[0]?.line).not.toBe(a.findings[0]?.line);
    expect(b.fps).toEqual(a.fps);
  });

  it('ignore indentation and whitespace changes on the flagged line', async () => {
    const a = await fingerprintsOf(ACTION);
    const b = await fingerprintsOf(
      ACTION.replace('export async function', 'export   async   function'),
    );
    expect(b.fps).toEqual(a.fps);
  });

  it('change when the flagged code changes', async () => {
    const a = await fingerprintsOf(ACTION);
    const b = await fingerprintsOf(ACTION.replace('deleteUser', 'removeUser'));
    expect(b.fps).not.toEqual(a.fps);
  });

  it('are unique for identical findings in one file', async () => {
    const two = `'use server';
export async function save(id: string) {
  await db.item.update({ where: { id }, data: {} });
}
export async function save2(id: string) {
  await db.item.update({ where: { id }, data: {} });
}
`;
    const { findings, fps } = await fingerprintsOf(two);
    expect(findings.length).toBeGreaterThanOrEqual(2);
    expect(new Set(fps).size).toBe(fps.length);
  });

  it('gives repeated identical lines distinct, order-based suffixes', () => {
    const root = makeProject({ 'a.ts': 'x\nx\n' });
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
    const [first, second] = fingerprintFindings(root, [f(2), f(1)]);
    expect(first).toMatch(/-2$/);
    expect(second).toMatch(/-1$/);
    expect(first?.slice(0, 32)).toBe(second?.slice(0, 32));
  });

  it('fall back gracefully when the file cannot be read', () => {
    const root = makeProject({});
    const [fp] = fingerprintFindings(root, [
      {
        ruleId: 'NA006',
        ruleName: 'x',
        severity: 'high',
        message: 'm',
        file: 'missing.json',
        line: 3,
        column: 1,
        fix: '',
        docsUrl: '',
      },
    ]);
    expect(fp).toMatch(/^[0-9a-f]{32}-1$/);
  });
});

describe('fingerprint robustness', () => {
  const dup = (line: number) => ({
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

  it('keeps the hash part of surviving duplicates when an earlier duplicate is removed', () => {
    const root = makeProject({ 'a.ts': 'x\nx\nx\n' });
    const hashes = (fs: ReturnType<typeof dup>[]) =>
      fingerprintFindings(root, fs).map((fp) => fp.slice(0, 32));
    const all = hashes([dup(1), dup(2), dup(3)]);
    const rest = hashes([dup(2), dup(3)]);
    expect(rest).toEqual(all.slice(1));
  });

  it('handles CRLF line endings and indentation identically to LF', () => {
    const lf = makeProject({ 'a.ts': 'a\n  foo()\n' });
    const crlf = makeProject({ 'a.ts': 'a\r\n\tfoo()\r\n' });
    expect(fingerprintFindings(crlf, [dup(2)])).toEqual(fingerprintFindings(lf, [dup(2)]));
  });

  it('ignores the message for NA004 and NA006 whose messages contain volatile data', () => {
    const root = makeProject({ 'package.json': '{}' });
    const f = (ruleId: string, message: string) => ({
      ...dup(1),
      ruleId,
      message,
      file: 'package.json',
    });
    for (const id of ['NA004', 'NA006']) {
      expect(fingerprintFindings(root, [f(id, 'one')])).toEqual(
        fingerprintFindings(root, [f(id, 'two')]),
      );
    }
    expect(fingerprintFindings(root, [f('NA001', 'one')])).not.toEqual(
      fingerprintFindings(root, [f('NA001', 'two')]),
    );
  });
});

describe('createBaseline', () => {
  it('is deterministic, sorted and carries no timestamps', async () => {
    const root = fixture('vulnerable-app');
    const { findings } = await audit(root, { config: {} });
    const one = formatBaseline(createBaseline(root, findings));
    const two = formatBaseline(createBaseline(root, [...findings].reverse()));
    expect(two).toBe(one);
    const doc = JSON.parse(one);
    expect(doc).toMatchObject({ version: 1, tool: 'nextaudit' });
    expect(doc.findings).toHaveLength(findings.length);
    expect(new Set(doc.findings.map((e: { fingerprint: string }) => e.fingerprint)).size).toBe(
      findings.length,
    );
    expect(one).not.toMatch(/generatedAt|timestamp/i);
  });
});

describe('cli --baseline-write', () => {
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

  it('writes nextaudit-baseline.json into the scanned path and exits 0 despite findings', async () => {
    const root = makeProject(files(ACTION));
    expect(await main([root, '--baseline-write'])).toBe(0);
    const target = join(root, 'nextaudit-baseline.json');
    expect(existsSync(target)).toBe(true);
    const doc = JSON.parse(readFileSync(target, 'utf8'));
    expect(doc.findings.some((e: { ruleId: string }) => e.ruleId === 'NA001')).toBe(true);
    expect(stderr).toContain('baseline with');
    expect(stdout).toBe('');
  });

  it('honours --baseline-file', async () => {
    const root = makeProject(files(ACTION));
    const target = join(makeProject({}), 'custom.json');
    expect(await main([root, '--baseline-write', '--baseline-file', target])).toBe(0);
    expect(JSON.parse(readFileSync(target, 'utf8')).version).toBe(1);
    expect(existsSync(join(root, 'nextaudit-baseline.json'))).toBe(false);
  });

  it('writes an empty baseline for a clean project', async () => {
    const root = fixture('clean-app');
    const target = join(makeProject({}), 'b.json');
    expect(await main([root, '--baseline-write', '--baseline-file', target])).toBe(0);
    expect(JSON.parse(readFileSync(target, 'utf8')).findings).toEqual([]);
  });

  it('is idempotent and excludes inline-suppressed findings', async () => {
    const suppressed = ACTION.replace(
      'export async function',
      '// nextaudit-ignore NA001\nexport async function',
    );
    const root = makeProject(files(suppressed));
    expect(await main([root, '--baseline-write'])).toBe(0);
    const target = join(root, 'nextaudit-baseline.json');
    const first = readFileSync(target, 'utf8');
    expect(JSON.parse(first).findings.some((e: { ruleId: string }) => e.ruleId === 'NA001')).toBe(
      false,
    );
    expect(await main([root, '--baseline-write'])).toBe(0);
    expect(readFileSync(target, 'utf8')).toBe(first);
  });

  it('fails with exit code 2 when the baseline cannot be written', async () => {
    const root = makeProject(files(ACTION));
    const target = join(root, 'missing-dir', 'b.json');
    expect(await main([root, '--baseline-write', '--baseline-file', target])).toBe(2);
    expect(stderr).toContain('cannot write baseline');
    expect(await main([root, '--baseline-write', '--baseline-file', ''])).toBe(2);
  });

  it('rejects incompatible flags with exit code 2', async () => {
    const root = makeProject(files(ACTION));
    expect(await main([root, '--baseline-write', '--json'])).toBe(2);
    expect(await main([root, '--baseline-write', '-o', 'x.txt'])).toBe(2);
    expect(await main([root, '--baseline-file', 'x.json'])).toBe(2);
  });
});

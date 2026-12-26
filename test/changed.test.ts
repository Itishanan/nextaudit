import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { changedFilesSince, filterChanged } from '../src/changed.js';
import { main } from '../src/cli-main.js';
import type { Finding } from '../src/types.js';
import { makeProject } from './helpers.js';

const VULN = (name: string): string =>
  `export default function ${name}({ html }: { html: string }) {\n  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n}\n`;

function git(cwd: string, ...args: string[]): void {
  execFileSync('git', args, {
    cwd,
    stdio: 'ignore',
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 't',
      GIT_AUTHOR_EMAIL: 't@example.com',
      GIT_COMMITTER_NAME: 't',
      GIT_COMMITTER_EMAIL: 't@example.com',
    },
  });
}

function write(root: string, rel: string, content: string): void {
  mkdirSync(join(root, rel, '..'), { recursive: true });
  writeFileSync(join(root, rel), content);
}

/** Repo with `main` holding two vulnerable pages, and a `feature` branch adding a third. */
function makeRepo(): string {
  const root = makeProject({
    'package.json': JSON.stringify({ dependencies: { next: '15.1.0', react: '19.0.0' } }),
    'app/old/page.tsx': VULN('Old'),
    'app/other/page.tsx': VULN('Other'),
  });
  git(root, 'init', '-q', '-b', 'main');
  git(root, 'add', '.');
  git(root, 'commit', '-q', '-m', 'base');
  git(root, 'checkout', '-q', '-b', 'feature');
  write(root, 'app/new/page.tsx', VULN('New'));
  git(root, 'add', '.');
  git(root, 'commit', '-q', '-m', 'add new');
  return root;
}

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
afterEach(() => vi.restoreAllMocks());

const filesOf = (json: string): string[] =>
  [...new Set((JSON.parse(json).findings as Finding[]).map((f) => f.file))].sort();

describe('changedFilesSince', () => {
  it('lists committed, modified and untracked files, but not unchanged ones', () => {
    const root = makeRepo();
    write(root, 'app/old/page.tsx', VULN('Old') + '// edited\n');
    write(root, 'app/untracked/page.tsx', VULN('Untracked'));
    expect([...changedFilesSince(root, 'main')].sort()).toEqual([
      'app/new/page.tsx',
      'app/old/page.tsx',
      'app/untracked/page.tsx',
    ]);
  });

  it('uses the merge-base, so commits that landed on the base branch are not "changed"', () => {
    const root = makeRepo();
    git(root, 'checkout', '-q', 'main');
    write(root, 'app/other/page.tsx', VULN('Other') + '// main moved on\n');
    git(root, 'commit', '-q', '-am', 'main moves');
    git(root, 'checkout', '-q', 'feature');
    expect([...changedFilesSince(root, 'main')]).toEqual(['app/new/page.tsx']);
  });

  it('is relative to the scanned directory when it is a subdirectory of the repo', () => {
    const root = makeProject({
      'apps/web/package.json': JSON.stringify({ dependencies: { next: '15.1.0' } }),
      'apps/web/app/a/page.tsx': VULN('A'),
      'apps/api/x.ts': 'export {};\n',
    });
    git(root, 'init', '-q', '-b', 'main');
    git(root, 'add', '.');
    git(root, 'commit', '-q', '-m', 'base');
    write(root, 'apps/web/app/b/page.tsx', VULN('B'));
    write(root, 'apps/api/y.ts', 'export {};\n');
    expect([...changedFilesSince(join(root, 'apps/web'), 'HEAD')]).toEqual(['app/b/page.tsx']);
  });

  it('rejects unknown refs, non-repos and option-looking refs with a helpful message', () => {
    const root = makeRepo();
    expect(() => changedFilesSince(root, 'nope')).toThrow(/unknown git ref "nope"/);
    expect(() => changedFilesSince(root, '')).toThrow(/requires a git ref/);
    expect(() => changedFilesSince(root, '--output=x')).toThrow(/requires a git ref/);
    const plain = makeProject({ 'a.txt': 'x' });
    expect(() => changedFilesSince(plain, 'main')).toThrow(/not in one|work tree/);
  });
});

describe('filterChanged', () => {
  it('matches on normalised paths', () => {
    const f = { file: 'a\\b.ts' } as Finding;
    expect(filterChanged([f, { file: 'c.ts' } as Finding], new Set(['a/b.ts']))).toEqual([f]);
  });
});

describe('cli --changed-since', () => {
  it('reports only findings in changed files and says how many were hidden', async () => {
    const root = makeRepo();
    expect(await main([root, '--changed-since', 'main', '--json', '--fail-on', 'none'])).toBe(0);
    expect(filesOf(stdout)).toEqual(['app/new/page.tsx']);
    expect(stderr).toMatch(
      /--changed-since main: 1 changed file\(s\); [1-9]\d* finding\(s\) in unchanged files hidden/,
    );
  });

  it('gates --fail-on on changed files only', async () => {
    const root = makeRepo();
    // Unchanged pages are vulnerable, but nothing changed relative to HEAD.
    expect(await main([root, '--changed-since', 'HEAD', '--json', '--fail-on', 'low'])).toBe(0);
    expect(JSON.parse(stdout).findings).toEqual([]);
    stdout = '';
    expect(await main([root, '--changed-since', 'main', '--json', '--fail-on', 'low'])).toBe(1);
  });

  it('combines with --baseline', async () => {
    const root = makeRepo();
    const baseline = join(root, 'baseline.json');
    expect(await main([root, '--baseline-write', '--baseline-file', baseline])).toBe(0);
    stdout = '';
    expect(
      await main([
        root,
        '--changed-since',
        'main',
        '--baseline',
        baseline,
        '--json',
        '--fail-on',
        'low',
      ]),
    ).toBe(0);
    expect(JSON.parse(stdout).findings).toEqual([]);
  });

  it('does not report baseline entries for unchanged files as stale', async () => {
    const root = makeRepo();
    const baseline = join(root, 'baseline.json');
    expect(await main([root, '--baseline-write', '--baseline-file', baseline])).toBe(0);
    stderr = '';
    await main([root, '--changed-since', 'main', '--baseline', baseline, '--fail-on', 'none']);
    expect(stderr).not.toMatch(/no longer match|nothing matched/);
  });

  it('fails fast on a bad ref, before scanning', async () => {
    const root = makeRepo();
    expect(await main([root, '--changed-since', 'nope', '--fail-on', 'none'])).toBe(2);
    expect(stdout).toBe('');
  });

  it('works when scanning a subdirectory of the repo', async () => {
    const root = makeProject({
      'apps/web/package.json': JSON.stringify({ dependencies: { next: '15.1.0' } }),
      'apps/web/app/a/page.tsx': VULN('A'),
    });
    git(root, 'init', '-q', '-b', 'main');
    git(root, 'add', '.');
    git(root, 'commit', '-q', '-m', 'base');
    write(root, 'apps/web/app/b/page.tsx', VULN('B'));
    const web = join(root, 'apps/web');
    expect(await main([web, '--changed-since', 'HEAD', '--json', '--fail-on', 'none'])).toBe(0);
    expect(filesOf(stdout)).toEqual(['app/b/page.tsx']);
  });

  it('includes renamed files, ignores deleted and gitignored ones, accepts tags and SHAs', async () => {
    const root = makeRepo();
    git(root, 'tag', 'v-base', 'main');
    git(root, 'mv', 'app/old/page.tsx', 'app/moved page.tsx');
    git(root, 'rm', '-q', 'app/other/page.tsx');
    write(root, '.gitignore', 'ignored/\n');
    write(root, 'ignored/page.tsx', VULN('Ignored'));
    git(root, 'add', '.');
    git(root, 'commit', '-q', '-m', 'rename, delete');
    const sha = execFileSync('git', ['rev-parse', 'main'], { cwd: root, encoding: 'utf8' }).trim();
    for (const ref of ['v-base', sha, 'HEAD~1']) {
      expect([...changedFilesSince(root, ref)].sort(), ref).toEqual(
        ref === 'HEAD~1'
          ? ['.gitignore', 'app/moved page.tsx']
          : ['.gitignore', 'app/moved page.tsx', 'app/new/page.tsx'],
      );
    }
  });

  it('exits 2 for an unknown ref, an empty ref, and --baseline-write', async () => {
    const root = makeRepo();
    expect(await main([root, '--changed-since', 'nope'])).toBe(2);
    expect(stderr).toContain('unknown git ref');
    expect(await main([root, '--changed-since', ''])).toBe(2);
    expect(await main([root, '--changed-since', 'main', '--baseline-write'])).toBe(2);
    expect(await main([root, '--changed-since'])).toBe(2);
  });
});

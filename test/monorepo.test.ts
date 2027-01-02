import { describe, expect, it } from 'vitest';
import { audit } from '../src/audit.js';
import { formatJson } from '../src/reporters/json.js';
import { formatMarkdown } from '../src/reporters/markdown.js';
import { formatPretty } from '../src/reporters/pretty.js';
import { findWorkspaceApps } from '../src/workspaces.js';
import { makeProject } from './helpers.js';

const action = `'use server';\nexport async function deleteUser(id: string) { await db.user.delete(id); }\n`;
const next = (name: string, version = '15.2.4') =>
  JSON.stringify({ name, dependencies: { next: version, react: '19.0.0' } });

const monorepo = (extra: Record<string, string> = {}) => ({
  'package.json': JSON.stringify({
    name: 'root',
    private: true,
    workspaces: ['apps/*', 'packages/*'],
  }),
  'apps/web/package.json': next('web'),
  'apps/web/app/actions.ts': action,
  'apps/admin/package.json': next('admin', '14.2.25'),
  'apps/admin/app/actions.ts': action,
  'packages/ui/package.json': JSON.stringify({ name: 'ui', dependencies: { react: '19.0.0' } }),
  'packages/ui/src/button.tsx': 'export const B = () => null;\n',
  ...extra,
});

describe('findWorkspaceApps', () => {
  it('finds Next.js apps from npm/yarn workspaces and skips non-Next packages', () => {
    expect(findWorkspaceApps(makeProject(monorepo()))).toEqual(['apps/admin', 'apps/web']);
  });

  it('reads the { packages: [] } workspaces form', () => {
    const root = makeProject({
      ...monorepo(),
      'package.json': JSON.stringify({ workspaces: { packages: ['apps/*'] } }),
    });
    expect(findWorkspaceApps(root)).toEqual(['apps/admin', 'apps/web']);
  });

  it('reads pnpm-workspace.yaml, including negations and comments', () => {
    const root = makeProject({
      ...monorepo(),
      'package.json': JSON.stringify({ name: 'root' }),
      'pnpm-workspace.yaml': `packages:\n  - 'apps/*' # the apps\n  - "packages/*"\n  - '!apps/admin'\n`,
    });
    expect(findWorkspaceApps(root)).toEqual(['apps/web']);
  });

  it('detects an app by next.config.* even without a next dependency', () => {
    const root = makeProject({
      'package.json': JSON.stringify({ workspaces: ['apps/*'] }),
      'apps/site/package.json': JSON.stringify({ name: 'site' }),
      'apps/site/next.config.mjs': 'export default {};\n',
    });
    expect(findWorkspaceApps(root)).toEqual(['apps/site']);
  });

  it('ignores non-string workspace entries instead of crashing', () => {
    const root = makeProject({
      ...monorepo(),
      'package.json': JSON.stringify({ workspaces: [1, null, 'apps/*'] }),
    });
    expect(findWorkspaceApps(root)).toEqual(['apps/admin', 'apps/web']);
  });

  it.each([
    ['un-indented block list', "packages:\n- 'apps/*'\n"],
    ['flow list', 'packages: [\'apps/*\', "packages/*"]\n'],
    ['CRLF line endings', "packages:\r\n  - 'apps/*'\r\n"],
  ])('reads pnpm-workspace.yaml with %s', (_name, yaml) => {
    const root = makeProject({
      ...monorepo(),
      'package.json': JSON.stringify({ name: 'root' }),
      'pnpm-workspace.yaml': yaml,
    });
    expect(findWorkspaceApps(root)).toEqual(['apps/admin', 'apps/web']);
  });

  it('treats a trailing slash in a negated pattern like the bare path', () => {
    const root = makeProject({
      ...monorepo(),
      'package.json': JSON.stringify({ workspaces: ['apps/*', '!apps/admin/'] }),
    });
    expect(findWorkspaceApps(root)).toEqual(['apps/web']);
  });

  it('supports nested ** patterns', () => {
    const root = makeProject({
      'package.json': JSON.stringify({ workspaces: ['apps/**'] }),
      'apps/group/deep/package.json': next('deep'),
    });
    expect(findWorkspaceApps(root)).toEqual(['apps/group/deep']);
  });

  it('returns [] when the root is itself a Next.js app, even with workspaces', () => {
    const root = makeProject({
      ...monorepo(),
      'package.json': JSON.stringify({ workspaces: ['apps/*'], dependencies: { next: '15.2.4' } }),
    });
    expect(findWorkspaceApps(root)).toEqual([]);
  });

  it('returns [] without workspaces', () => {
    expect(findWorkspaceApps(makeProject({ 'package.json': '{}' }))).toEqual([]);
  });

  it('ignores workspace globs that match files or node_modules', () => {
    const root = makeProject({
      'package.json': JSON.stringify({ workspaces: ['*'] }),
      'node_modules/next/package.json': next('next'),
      'README.md': 'hi',
    });
    expect(findWorkspaceApps(root)).toEqual([]);
  });
});

describe('audit of a monorepo', () => {
  it('reports findings per app with root-relative paths', async () => {
    const result = await audit(makeProject(monorepo()), { config: {} });
    const na001 = result.findings.filter((f) => f.ruleId === 'NA001');
    expect(na001.map((f) => f.file).sort()).toEqual([
      'apps/admin/app/actions.ts',
      'apps/web/app/actions.ts',
    ]);
    expect(na001.map((f) => f.app).sort()).toEqual(['apps/admin', 'apps/web']);
    expect(result.apps?.map((a) => a.path)).toEqual(['apps/admin', 'apps/web']);
    expect(result.apps?.every((a) => a.findings > 0)).toBe(true);
  });

  it('does not scan packages that are not Next.js apps', async () => {
    const result = await audit(makeProject(monorepo()), { config: {} });
    expect(result.findings.some((f) => f.file.startsWith('packages/'))).toBe(false);
    expect(result.filesScanned).toBe(result.apps?.reduce((n, a) => n + a.filesScanned, 0));
  });

  it('checks every app independently (NA004 / NA010 in one app only)', async () => {
    const root = makeProject(
      monorepo({
        'apps/web/next.config.mjs': 'export default { productionBrowserSourceMaps: true };\n',
      }),
    );
    const result = await audit(root, { config: {} });
    const maps = result.findings.filter((f) => f.ruleId === 'NA010');
    expect(maps.map((f) => f.file)).toEqual(['apps/web/next.config.mjs']);
  });

  it('reports NA006 per app against each app’s own declared version', async () => {
    const result = await audit(makeProject(monorepo()), { config: {} });
    const versions = result.apps?.map((a) => [a.path, a.nextVersion]);
    expect(versions).toEqual([
      ['apps/admin', '14.2.25'],
      ['apps/web', '15.2.4'],
    ]);
    expect(result.nextVersion).toBeNull();
    const na006 = result.findings.filter((f) => f.ruleId === 'NA006');
    expect(na006.every((f) => f.file.endsWith('/package.json'))).toBe(true);
  });

  it('reports a single nextVersion when all apps agree', async () => {
    const root = makeProject(monorepo({ 'apps/admin/package.json': next('admin') }));
    expect((await audit(root, { config: {} })).nextVersion).toBe('15.2.4');
  });

  it('resolves the installed next version from the workspace root lockfile', async () => {
    const lock = JSON.stringify({ packages: { 'node_modules/next': { version: '15.4.1' } } });
    const root = makeProject(
      monorepo({
        'apps/admin/package.json': next('admin', '^15.0.0'),
        'apps/web/package.json': next('web', '^15.0.0'),
        'package-lock.json': lock,
      }),
    );
    const result = await audit(root, { config: {} });
    expect(result.apps?.map((a) => a.nextVersion)).toEqual(['15.4.1', '15.4.1']);
  });

  it('applies ignore globs relative to the scanned root, not to each app', async () => {
    const root = makeProject(monorepo());
    const rootRel = await audit(root, { config: { ignore: ['apps/admin/app/**'] } });
    expect(rootRel.findings.some((f) => f.app === 'apps/admin' && f.file.includes('/app/'))).toBe(
      false,
    );
    expect(rootRel.findings.some((f) => f.app === 'apps/web')).toBe(true);
    // a bare `app/**` pattern only matches a root-level `app/`, so it does not hide apps/*/app
    const bare = await audit(root, { config: { ignore: ['app/**'] } });
    expect(bare.findings.filter((f) => f.ruleId === 'NA001')).toHaveLength(2);
  });

  it('drops an app that is ignored entirely', async () => {
    const root = makeProject(monorepo());
    const result = await audit(root, { config: { ignore: ['apps/admin/**'] } });
    expect(result.apps?.map((a) => a.path)).toEqual(['apps/web']);
    expect(result.nextVersion).toBe('15.2.4');
  });

  it('does not scan a nested app twice', async () => {
    const root = makeProject({
      'package.json': JSON.stringify({ workspaces: ['apps/**'] }),
      'apps/a/package.json': next('a'),
      'apps/a/app/actions.ts': action,
      'apps/a/b/package.json': next('b'),
      'apps/a/b/app/actions.ts': action,
    });
    const result = await audit(root, { config: {} });
    const files = result.findings.filter((f) => f.ruleId === 'NA001').map((f) => f.file);
    expect(files.sort()).toEqual(['apps/a/app/actions.ts', 'apps/a/b/app/actions.ts']);
  });

  it('warns when an app has its own config file', async () => {
    const root = makeProject(monorepo({ 'apps/web/nextaudit.config.json': '{}' }));
    const result = await audit(root, { config: {} });
    expect(result.warnings.join('\n')).toContain('apps/web/nextaudit.config.json');
  });

  it('warns when pnpm-workspace.yaml yields no patterns', async () => {
    const root = makeProject({
      'package.json': JSON.stringify({ name: 'root' }),
      'pnpm-workspace.yaml': 'catalog:\n  next: 15.2.4\n',
    });
    const result = await audit(root, { config: {} });
    expect(result.warnings.join('\n')).toContain('pnpm-workspace.yaml');
  });

  it('picks each app’s version from a pnpm lockfile importer', async () => {
    const lock = `lockfileVersion: '9.0'\nimporters:\n  apps/admin:\n    dependencies:\n      next:\n        specifier: ^14.2.0\n        version: 14.2.25(react@19.0.0)\n  apps/web:\n    dependencies:\n      next:\n        specifier: ^15.0.0\n        version: 15.4.1(react@19.0.0)\npackages: {}\n`;
    const root = makeProject(
      monorepo({
        'apps/admin/package.json': next('admin', '^14.2.0'),
        'apps/web/package.json': next('web', '^15.0.0'),
        'pnpm-lock.yaml': lock,
      }),
    );
    const result = await audit(root, { config: {} });
    expect(result.apps?.map((a) => [a.path, a.nextVersion])).toEqual([
      ['apps/admin', '14.2.25'],
      ['apps/web', '15.4.1'],
    ]);
  });

  it('does not give an app a hoisted npm version outside its declared range', async () => {
    const lock = JSON.stringify({
      packages: {
        'node_modules/next': { version: '15.4.1' },
        'apps/admin/node_modules/next': { version: '14.2.25' },
      },
    });
    const root = makeProject(
      monorepo({
        'apps/admin/package.json': next('admin', '^14.2.0'),
        'apps/web/package.json': next('web', '^15.0.0'),
        'package-lock.json': lock,
      }),
    );
    const result = await audit(root, { config: {} });
    expect(result.apps?.map((a) => a.nextVersion)).toEqual(['14.2.25', '15.4.1']);
    const unrelated = makeProject(
      monorepo({
        'apps/admin/package.json': next('admin', '^14.2.0'),
        'package-lock.json': JSON.stringify({
          packages: { 'node_modules/next': { version: '15.4.1' } },
        }),
      }),
    );
    const hoisted = await audit(unrelated, { config: {} });
    expect(hoisted.apps?.find((a) => a.path === 'apps/admin')?.nextVersion).toBe('14.2.0');
  });

  it('points lockfile-derived NA006 findings at the app package.json', async () => {
    const lock = JSON.stringify({ packages: { 'node_modules/next': { version: '15.2.2' } } });
    const root = makeProject({
      'package.json': JSON.stringify({ workspaces: ['apps/*'] }),
      'apps/web/package.json': JSON.stringify({ name: 'web', dependencies: { next: '^15.2.0' } }),
      'package-lock.json': lock,
    });
    const result = await audit(root, { config: {} });
    const na006 = result.findings.filter((f) => f.ruleId === 'NA006');
    expect(na006.length).toBeGreaterThan(0);
    expect(na006.every((f) => f.file === 'apps/web/package.json')).toBe(true);
  });

  it('honours inline suppressions inside apps', async () => {
    const root = makeProject(
      monorepo({
        'apps/web/app/actions.ts': `'use server';\n// nextaudit-ignore NA001\nexport async function deleteUser(id: string) { await db.user.delete(id); }\n`,
      }),
    );
    const result = await audit(root, { config: {} });
    expect(result.suppressed).toBe(1);
    expect(result.findings.filter((f) => f.ruleId === 'NA001').map((f) => f.app)).toEqual([
      'apps/admin',
    ]);
  });

  it('applies rule severity overrides to every app', async () => {
    const result = await audit(makeProject(monorepo()), { config: { rules: { NA001: 'low' } } });
    const na001 = result.findings.filter((f) => f.ruleId === 'NA001');
    expect(na001).toHaveLength(2);
    expect(na001.every((f) => f.severity === 'low')).toBe(true);
  });

  it('leaves single-app projects unchanged (no apps, no app field)', async () => {
    const root = makeProject({
      'package.json': next('solo'),
      'app/actions.ts': action,
    });
    const result = await audit(root, { config: {} });
    expect(result.apps).toBeUndefined();
    expect(result.findings.every((f) => f.app === undefined)).toBe(true);
    expect(result.findings.some((f) => f.file === 'app/actions.ts')).toBe(true);
  });

  it('can still scan one app directly by path', async () => {
    const root = makeProject(monorepo());
    const result = await audit(`${root}/apps/web`, { config: {} });
    expect(result.apps).toBeUndefined();
    expect(result.findings.some((f) => f.file === 'app/actions.ts')).toBe(true);
  });

  it('returns a clean result for a workspace with no Next.js apps', async () => {
    const root = makeProject({
      'package.json': JSON.stringify({ workspaces: ['packages/*'] }),
      'packages/a/package.json': JSON.stringify({ name: 'a' }),
    });
    const result = await audit(root, { config: {} });
    expect(result.findings).toEqual([]);
    expect(result.apps).toBeUndefined();
  });
});

describe('monorepo reporters', () => {
  it('lists apps in pretty, json and markdown output', async () => {
    const result = await audit(makeProject(monorepo()), { config: {} });
    expect(formatPretty(result, { color: false })).toMatch(/Apps\n\s+apps\/admin next@14\.2\.25/);
    const json = JSON.parse(formatJson(result)) as { apps: { path: string }[] };
    expect(json.apps.map((a) => a.path)).toEqual(['apps/admin', 'apps/web']);
    expect(formatMarkdown(result)).toContain('2 apps');
  });

  it('keeps per-app counts in sync with filtered findings', async () => {
    const result = await audit(makeProject(monorepo()), { config: {} });
    const filtered = { ...result, findings: result.findings.filter((f) => f.app === 'apps/web') };
    const json = JSON.parse(formatJson(filtered)) as { apps: { path: string; findings: number }[] };
    expect(json.apps.find((a) => a.path === 'apps/admin')?.findings).toBe(0);
    expect(json.apps.find((a) => a.path === 'apps/web')?.findings).toBe(filtered.findings.length);
    expect(formatPretty({ ...filtered, findings: [] }, { color: false })).toMatch(
      /apps\/admin.*no issues/,
    );
  });

  it('omits apps for single-app scans', async () => {
    const result = await audit(makeProject({ 'package.json': next('solo') }), { config: {} });
    expect(formatPretty(result, { color: false })).not.toContain('Apps');
    expect(JSON.parse(formatJson(result))).not.toHaveProperty('apps');
  });
});

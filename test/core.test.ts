import { describe, expect, it } from 'vitest';
import { ConfigError, DEFAULT_AUTH_FUNCTIONS, resolveConfig } from '../src/config.js';
import { SuppressionIndex } from '../src/suppress.js';
import { appRoutePath, pagesRoutePath } from '../src/project.js';
import { dottedName, parseSource, walk, wildcardMatcher, type Node } from '../src/ast.js';

describe('resolveConfig', () => {
  it('returns defaults for an empty object', () => {
    const { config, warnings } = resolveConfig({});
    expect(config.failOn).toBe('high');
    expect(config.authFunctions).toEqual(DEFAULT_AUTH_FUNCTIONS);
    expect(warnings).toEqual([]);
  });

  it('extends (not replaces) default lists', () => {
    const { config } = resolveConfig({
      authFunctions: ['requireTeamMember'],
      ignore: ['scripts/**'],
    });
    expect(config.authFunctions).toContain('auth');
    expect(config.authFunctions).toContain('requireTeamMember');
    expect(config.ignore).toEqual(['scripts/**']);
  });

  it('accepts rule overrides and failOn', () => {
    const { config } = resolveConfig({ rules: { NA004: 'off', NA005: 'low' }, failOn: 'medium' });
    expect(config.rules).toEqual({ NA004: 'off', NA005: 'low' });
    expect(config.failOn).toBe('medium');
  });

  it('warns about unknown keys', () => {
    const { warnings } = resolveConfig({ rulez: {} } as Record<string, unknown>);
    expect(warnings[0]).toMatch(/unknown option "rulez"/);
  });

  it('rejects invalid values with a clear error', () => {
    expect(() => resolveConfig({ rules: { NA001: 'warn' } } as Record<string, unknown>)).toThrow(
      ConfigError,
    );
    expect(() => resolveConfig({ ignore: 'dist' } as Record<string, unknown>)).toThrow(
      /must be an array of strings/,
    );
    expect(() => resolveConfig({ failOn: 'everything' } as Record<string, unknown>)).toThrow(
      /failOn/,
    );
  });
});

describe('SuppressionIndex', () => {
  const text = [
    'const a = 1; // nextaudit-ignore NA001',
    '// nextaudit-ignore NA002, NA005',
    'const b = 2;',
    '{/* nextaudit-ignore */}',
    'const c = 3;',
    'const d = 4;',
    '# nextaudit-ignore-file NA004',
  ].join('\n');
  const index = new SuppressionIndex(text);

  it('suppresses on the same line', () => {
    expect(index.isSuppressed('NA001', 1)).toBe(true);
    expect(index.isSuppressed('NA002', 1)).toBe(false);
  });

  it('suppresses the next line, for listed rules only', () => {
    expect(index.isSuppressed('NA002', 3)).toBe(true);
    expect(index.isSuppressed('NA005', 3)).toBe(true);
    expect(index.isSuppressed('NA001', 3)).toBe(false);
  });

  it('a bare directive suppresses every rule on the next line only', () => {
    expect(index.isSuppressed('NA003', 5)).toBe(true);
    expect(index.isSuppressed('NA003', 6)).toBe(false);
  });

  it('supports file-level suppression', () => {
    expect(index.isSuppressed('NA004', 2)).toBe(true);
    expect(index.isSuppressed('NA004', 100)).toBe(true);
  });

  it('does not treat similar words as directives', () => {
    const other = new SuppressionIndex('// nextaudit-ignored NA001\nx');
    expect(other.isSuppressed('NA001', 2)).toBe(false);
  });
});

describe('route path helpers', () => {
  it('maps App Router files to URL paths', () => {
    expect(appRoutePath('app/api/users/route.ts')).toBe('/api/users');
    expect(appRoutePath('src/app/(admin)/dashboard/[id]/route.ts')).toBe('/dashboard/[id]');
    expect(appRoutePath('app/@modal/settings/actions.ts')).toBe('/settings');
    expect(appRoutePath('app/page.tsx')).toBe('/');
    expect(appRoutePath('lib/route.ts')).toBeNull();
  });

  it('maps Pages Router files to URL paths', () => {
    expect(pagesRoutePath('pages/api/users/index.ts')).toBe('/api/users');
    expect(pagesRoutePath('src/pages/api/hello.js')).toBe('/api/hello');
    expect(pagesRoutePath('pages/index.tsx')).toBe('/');
  });
});

describe('ast helpers', () => {
  it('parses TS, TSX and JS with JSX', () => {
    expect(parseSource('const f = <T,>(x: T) => x;', 'a.ts')).not.toBeNull();
    expect(parseSource('const el = <div>{x as string}</div>;', 'a.tsx')).not.toBeNull();
    expect(parseSource('export default () => <p/>;', 'a.js')).not.toBeNull();
  });

  it('builds dotted names for callees', () => {
    const ast = parseSource('prisma.user.update(); (await cookies()).get("a"); a?.b.c();', 'x.ts');
    const names: (string | null)[] = [];
    walk(ast!.program as Node, (node) => {
      if (node.type === 'CallExpression' || node.type === 'OptionalCallExpression') {
        names.push(dottedName(node.callee));
      }
    });
    expect(names).toEqual(['prisma.user.update', 'cookies().get', 'cookies', 'a.b.c']);
  });

  it('matches wildcard name patterns', () => {
    const match = wildcardMatcher(['auth', 'verify*', 'require*Session']);
    expect(match('auth')).toBe(true);
    expect(match('author')).toBe(false);
    expect(match('verifySession')).toBe(true);
    expect(match('requireUserSession')).toBe(true);
    expect(match('requireUser')).toBe(false);
  });
});

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, posix, relative, resolve, sep } from 'node:path';
import picomatch from 'picomatch';
import {
  calleeName,
  dottedName,
  isCall,
  isFunction,
  parseSource,
  topLevelBindings,
  walk,
  wildcardMatcher,
  type Node,
  type ParsedFile,
} from './ast.js';
import { DEFAULT_IGNORED_DIRS } from './config.js';
import type { NextAuditConfig } from './types.js';

export const SOURCE_EXTENSIONS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts'];
const MAX_FILE_BYTES = 1_000_000;

export interface PackageJson {
  name?: string;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  [key: string]: unknown;
}

function toPosix(path: string): string {
  return sep === '/' ? path : path.split(sep).join('/');
}

/**
 * Everything rules need to know about the scanned project. Files are read and parsed lazily and
 * cached, so rules can freely ask for the same file.
 */
export class ProjectContext {
  readonly root: string;
  readonly config: NextAuditConfig;
  /** All scanned files (project-relative POSIX paths), sorted. */
  readonly files: string[];
  readonly warnings: string[] = [];
  readonly isAuthName: (name: string) => boolean;
  private readonly fileSet: Set<string>;

  private readonly textCache = new Map<string, string | null>();
  private readonly parseCache = new Map<string, ParsedFile | null>();
  private readonly authHelperCache = new Map<string, Set<string>>();
  private packageJsonCache: PackageJson | null | undefined;

  /** Monorepo root, when this context scans one app inside a workspace (lockfiles live there). */
  readonly workspaceRoot: string | null;

  constructor(root: string, config: NextAuditConfig, files?: string[], workspaceRoot?: string) {
    this.root = resolve(root);
    this.workspaceRoot = workspaceRoot ? resolve(workspaceRoot) : null;
    this.config = config;
    this.files = files ?? discoverFiles(this.root, config.ignore);
    this.fileSet = new Set(this.files);
    this.isAuthName = wildcardMatcher(config.authFunctions);
  }

  get sourceFiles(): string[] {
    return this.files.filter((f) => SOURCE_EXTENSIONS.some((ext) => f.endsWith(ext)));
  }

  get envFiles(): string[] {
    return this.files.filter((f) => /(^|\/)\.env(\.[\w.-]+)?$/.test(f));
  }

  abs(rel: string): string {
    return join(this.root, rel);
  }

  exists(rel: string): boolean {
    return this.fileSet.has(rel) || existsSync(this.abs(rel));
  }

  /** Read a project file as UTF-8 (cached). Returns `null` if it does not exist. */
  readText(rel: string): string | null {
    if (this.textCache.has(rel)) return this.textCache.get(rel) ?? null;
    let text: string | null = null;
    try {
      text = readFileSync(this.abs(rel), 'utf8');
    } catch {
      text = null;
    }
    this.textCache.set(rel, text);
    return text;
  }

  /** Parse a source file (cached). Returns `null` for unreadable / unparseable files. */
  parse(rel: string): ParsedFile | null {
    if (this.parseCache.has(rel)) return this.parseCache.get(rel) ?? null;
    const code = this.readText(rel);
    let parsed: ParsedFile | null = null;
    if (code !== null) {
      const ast = parseSource(code, rel);
      if (ast) parsed = { rel, code, ast };
      else this.warnings.push(`${rel}: could not be parsed, skipped`);
    }
    this.parseCache.set(rel, parsed);
    return parsed;
  }

  /**
   * Read a file from the project, falling back to the same path at the workspace root. Used for
   * lockfiles and hoisted `node_modules`, which live at the monorepo root.
   */
  readTextUp(rel: string): string | null {
    const local = this.readText(rel);
    if (local !== null || !this.workspaceRoot) return local;
    try {
      return readFileSync(join(this.workspaceRoot, rel), 'utf8');
    } catch {
      return null;
    }
  }

  get packageJson(): PackageJson | null {
    if (this.packageJsonCache === undefined) {
      const text = this.readText('package.json');
      try {
        this.packageJsonCache = text ? (JSON.parse(text) as PackageJson) : null;
      } catch {
        this.warnings.push('package.json: invalid JSON');
        this.packageJsonCache = null;
      }
    }
    return this.packageJsonCache;
  }

  /** Declared `next` dependency range from package.json, if any. */
  get declaredNextRange(): string | null {
    const pkg = this.packageJson;
    return pkg?.dependencies?.next ?? pkg?.devDependencies?.next ?? null;
  }

  /** First existing file among candidates (project-relative). */
  findFirst(candidates: string[]): string | null {
    return candidates.find((c) => this.fileSet.has(c)) ?? null;
  }

  /** `next.config.*` file, if present. */
  get nextConfigFile(): string | null {
    return this.findFirst(['js', 'mjs', 'cjs', 'ts', 'mts'].map((ext) => `next.config.${ext}`));
  }

  /** `middleware.*` or (Next.js 16+) `proxy.*`, at the root or under `src/`. */
  get middlewareFile(): string | null {
    const names: string[] = [];
    for (const base of ['middleware', 'proxy']) {
      for (const dir of ['', 'src/']) {
        for (const ext of ['ts', 'js', 'mjs', 'tsx', 'jsx']) names.push(`${dir}${base}.${ext}`);
      }
    }
    return this.findFirst(names);
  }

  /** 1-based line of the first line containing `needle` in a file, or 1. */
  lineContaining(rel: string, needle: string | RegExp): number {
    const text = this.readText(rel);
    if (!text) return 1;
    const lines = text.split(/\r?\n/);
    const index = lines.findIndex((l) =>
      typeof needle === 'string' ? l.includes(needle) : needle.test(l),
    );
    return index === -1 ? 1 : index + 1;
  }

  /**
   * Resolve an import specifier from `fromRel` to a project file. Supports relative paths and the
   * common `@/` and `~/` aliases (mapped to the root or `src/`).
   */
  resolveImport(fromRel: string, specifier: string): string | null {
    let bases: string[];
    if (specifier.startsWith('.')) {
      bases = [posix.normalize(posix.join(posix.dirname(fromRel), specifier))];
    } else if (specifier.startsWith('@/') || specifier.startsWith('~/')) {
      const rest = specifier.slice(2);
      bases = [`src/${rest}`, rest];
    } else {
      return null;
    }
    for (const base of bases) {
      const candidates = [
        base,
        ...SOURCE_EXTENSIONS.map((ext) => base + ext),
        ...SOURCE_EXTENSIONS.map((ext) => `${base}/index${ext}`),
      ];
      // `import './x.js'` pointing at x.ts (TS ESM convention)
      if (/\.(m|c)?js$/.test(base)) {
        const stem = base.replace(/\.(m|c)?js$/, '');
        candidates.push(...SOURCE_EXTENSIONS.map((ext) => stem + ext));
      }
      const hit = candidates.find((c) => this.fileSet.has(c));
      if (hit) return hit;
    }
    return null;
  }

  /**
   * Names (local and exported) of functions in `rel` that perform an auth check, directly or via
   * other helpers. Resolves imports from project files up to a small depth.
   */
  authHelpers(rel: string, depth = 0): Set<string> {
    const cached = this.authHelperCache.get(rel);
    if (cached) return cached;
    const helpers = new Set<string>();
    // Seed the cache first so import cycles terminate.
    this.authHelperCache.set(rel, helpers);
    const parsed = this.parse(rel);
    if (!parsed) return helpers;

    // Imported names that resolve to auth helpers in other project files.
    if (depth < 3) {
      for (const stmt of parsed.ast.program.body) {
        if (stmt.type !== 'ImportDeclaration') continue;
        const target = this.resolveImport(rel, stmt.source.value);
        if (!target) continue;
        const remote = this.authHelpers(target, depth + 1);
        for (const spec of stmt.specifiers) {
          const importedName =
            spec.type === 'ImportSpecifier'
              ? spec.imported.type === 'Identifier'
                ? spec.imported.name
                : spec.imported.value
              : 'default';
          if (remote.has(importedName)) helpers.add(spec.local.name);
        }
      }
    }

    // Local functions: iterate to a fixed point so helper-of-helper chains are found.
    const bindings = topLevelBindings(parsed.ast);
    const exportedAs = new Map<string, string[]>();
    for (const stmt of parsed.ast.program.body) {
      if (stmt.type === 'ExportNamedDeclaration' && !stmt.source) {
        for (const spec of stmt.specifiers) {
          if (spec.type !== 'ExportSpecifier') continue;
          const exported =
            spec.exported.type === 'Identifier' ? spec.exported.name : spec.exported.value;
          exportedAs.set(spec.local.name, [...(exportedAs.get(spec.local.name) ?? []), exported]);
        }
      }
      if (stmt.type === 'ExportDefaultDeclaration') {
        const decl = stmt.declaration;
        if (decl.type === 'Identifier') {
          exportedAs.set(decl.name, [...(exportedAs.get(decl.name) ?? []), 'default']);
        } else if (decl.type === 'FunctionDeclaration' && decl.id) {
          exportedAs.set(decl.id.name, [...(exportedAs.get(decl.id.name) ?? []), 'default']);
        }
      }
    }
    let changed = true;
    while (changed) {
      changed = false;
      for (const [name, node] of bindings) {
        if (helpers.has(name)) continue;
        if (!isFunction(node) && !isCall(node)) continue;
        if (this.containsAuthCall(node, helpers)) {
          helpers.add(name);
          for (const alias of exportedAs.get(name) ?? []) helpers.add(alias);
          changed = true;
        }
      }
    }
    return helpers;
  }

  /** Does `node` contain a call to an auth function (configured names or resolved helpers)? */
  containsAuthCall(node: Node, helpers: Set<string>): boolean {
    let found = false;
    walk(node, (child) => {
      if (found) return false;
      if (isCall(child)) {
        const name = calleeName(child);
        const full = dottedName(child.callee);
        if (
          (name && (this.isAuthName(name) || helpers.has(name))) ||
          (full && this.isAuthName(full))
        ) {
          found = true;
          return false;
        }
      }
      return undefined;
    });
    return found;
  }

  /** Convenience: does a function in `rel` check auth (using that file's resolved helpers)? */
  checksAuth(rel: string, node: Node): boolean {
    return this.containsAuthCall(node, this.authHelpers(rel));
  }
}

/** App Router directories present in the project. */
export function appDirs(files: string[]): string[] {
  return ['app', 'src/app'].filter((dir) => files.some((f) => f.startsWith(`${dir}/`)));
}

/** Pages Router directories present in the project. */
export function pagesDirs(files: string[]): string[] {
  return ['pages', 'src/pages'].filter((dir) => files.some((f) => f.startsWith(`${dir}/`)));
}

/**
 * URL path for an App Router file, e.g. `app/(admin)/dashboard/[id]/route.ts` → `/dashboard/[id]`.
 * Route groups `(x)` and parallel-route slots `@x` do not contribute to the URL.
 */
export function appRoutePath(rel: string): string | null {
  const match = /^(?:src\/)?app\/(.*)$/.exec(rel);
  if (!match) return null;
  const segments = (match[1] ?? '').split('/').slice(0, -1);
  const kept = segments.filter((s) => !/^\(.*\)$/.test(s) && !s.startsWith('@') && s !== '.');
  return `/${kept.join('/')}`.replace(/\/+$/, '') || '/';
}

/** URL path for a Pages Router file, e.g. `pages/api/users/index.ts` → `/api/users`. */
export function pagesRoutePath(rel: string): string | null {
  const match = /^(?:src\/)?pages\/(.*)\.[cm]?[jt]sx?$/.exec(rel);
  if (!match) return null;
  const path = `/${match[1]}`.replace(/\/index$/, '');
  return path === '' ? '/' : path;
}

/** Recursively list project files, skipping dependency/build folders and ignore globs. */
export function discoverFiles(root: string, ignore: string[] = []): string[] {
  const isIgnored = ignore.length > 0 ? picomatch(ignore, { dot: true }) : () => false;
  const ignoredDirs = new Set(DEFAULT_IGNORED_DIRS);
  const out: string[] = [];
  const visit = (dir: string): void => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const abs = join(dir, entry.name);
      const rel = toPosix(relative(root, abs));
      if (entry.isDirectory()) {
        if (ignoredDirs.has(entry.name)) continue;
        if (isIgnored(rel) || isIgnored(`${rel}/`)) continue;
        visit(abs);
      } else if (entry.isFile()) {
        if (isIgnored(rel)) continue;
        const isSource = SOURCE_EXTENSIONS.some((ext) => entry.name.endsWith(ext));
        const isEnv = /^\.env(\.[\w.-]+)?$/.test(entry.name);
        const isMeta = [
          'package.json',
          'package-lock.json',
          'pnpm-lock.yaml',
          'yarn.lock',
          'vercel.json',
        ].includes(entry.name);
        if (!isSource && !isEnv && !isMeta) continue;
        if (isSource && entry.name.endsWith('.d.ts')) continue;
        try {
          if (statSync(abs).size > MAX_FILE_BYTES) continue;
        } catch {
          continue;
        }
        out.push(rel);
      }
    }
  };
  visit(root);
  return out.sort();
}

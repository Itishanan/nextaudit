import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, posix } from 'node:path';
import picomatch from 'picomatch';
import { DEFAULT_IGNORED_DIRS } from './config.js';

const NEXT_CONFIGS = ['js', 'mjs', 'cjs', 'ts', 'mts'].map((ext) => `next.config.${ext}`);

interface PackageManifest {
  workspaces?: string[] | { packages?: string[] };
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
}

function readManifest(dir: string): PackageManifest | null {
  try {
    return JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')) as PackageManifest;
  } catch {
    return null;
  }
}

/** Does this directory look like a Next.js app (a `next` dependency or a `next.config.*`)? */
export function isNextApp(dir: string): boolean {
  const pkg = readManifest(dir);
  if (pkg?.dependencies?.next || pkg?.devDependencies?.next) return true;
  return NEXT_CONFIGS.some((name) => existsSync(join(dir, name)));
}

/** Minimal `packages:` list reader for pnpm-workspace.yaml (no YAML dependency needed). */
function pnpmWorkspacePatterns(root: string): string[] {
  let text: string;
  try {
    text = readFileSync(join(root, 'pnpm-workspace.yaml'), 'utf8');
  } catch {
    return [];
  }
  const unquote = (v: string): string => v.trim().replace(/^(['"])(.*)\1$/, '$2');
  const patterns: string[] = [];
  let inPackages = false;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/(^|\s)#.*$/, '').trimEnd();
    const key = /^packages\s*:\s*(.*)$/.exec(line);
    if (key) {
      const rest = (key[1] ?? '').trim();
      if (rest.startsWith('[')) {
        // flow style: packages: ['apps/*', 'packages/*']
        const inner = rest.replace(/^\[/, '').replace(/\].*$/, '');
        patterns.push(...inner.split(',').map(unquote).filter(Boolean));
        inPackages = false;
      } else {
        inPackages = true;
      }
      continue;
    }
    if (!inPackages) continue;
    // block style, indented or not
    const item = /^\s*-\s+(.+)$/.exec(line);
    if (item?.[1]) patterns.push(unquote(item[1]));
    else if (line.trim() !== '' && !/^\s/.test(line)) inPackages = false;
  }
  return patterns;
}

/** Workspace glob patterns declared by the root (npm/yarn `workspaces`, pnpm-workspace.yaml). */
export function workspacePatterns(root: string): string[] {
  const pkg = readManifest(root);
  const declared = Array.isArray(pkg?.workspaces) ? pkg.workspaces : pkg?.workspaces?.packages;
  const strings = (declared ?? []).filter((p): p is string => typeof p === 'string');
  return [...strings, ...pnpmWorkspacePatterns(root)];
}

function listDirs(root: string, rel: string, depth: number, out: string[]): void {
  let entries;
  try {
    entries = readdirSync(join(root, rel), { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (!entry.isDirectory() || DEFAULT_IGNORED_DIRS.includes(entry.name)) continue;
    if (entry.name.startsWith('.')) continue;
    const child = rel ? `${rel}/${entry.name}` : entry.name;
    out.push(child);
    if (depth > 1) listDirs(root, child, depth - 1, out);
  }
}

/**
 * Next.js apps inside a monorepo, as root-relative POSIX paths, sorted. Returns `[]` when the root
 * is itself a Next.js app (it is then scanned as a single project) or declares no workspaces.
 */
export function findWorkspaceApps(root: string): string[] {
  if (isNextApp(root)) return [];
  const patterns = workspacePatterns(root);
  if (patterns.length === 0) return [];
  const clean = (p: string): string => posix.normalize(p).replace(/\/+$/, '');
  const negated = patterns.filter((p) => p.startsWith('!')).map((p) => clean(p.slice(1)));
  const included = patterns.filter((p) => !p.startsWith('!')).map(clean);
  if (included.length === 0) return [];
  const isIncluded = picomatch(included);
  const isExcluded = negated.length > 0 ? picomatch(negated) : () => false;
  const maxDepth = Math.max(
    1,
    ...included.map((p) => (p.includes('**') ? 4 : p.split('/').length)),
  );
  const dirs: string[] = [];
  listDirs(root, '', maxDepth, dirs);
  return dirs.filter((d) => isIncluded(d) && !isExcluded(d) && isNextApp(join(root, d))).sort();
}

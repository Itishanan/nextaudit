import { relative, sep } from 'node:path';
import semver from 'semver';
import type { ProjectContext } from './project.js';

export interface NextVersionInfo {
  version: string;
  /** Where the version came from. `declared` means only a package.json range was available. */
  source: 'installed' | 'package-lock.json' | 'pnpm-lock.yaml' | 'yarn.lock' | 'declared';
  /** File to point findings at. */
  file: string;
  /** The raw range from package.json, when present. */
  declaredRange: string | null;
}

/** Does `version` satisfy the declared range? Unknown / non-semver ranges (`workspace:*`) pass. */
function fitsRange(version: string, range: string | null): boolean {
  if (!range || !semver.validRange(range)) return true;
  return semver.satisfies(version, range, { includePrerelease: true });
}

function fromPackageLock(text: string, app?: string): string | null {
  try {
    const lock = JSON.parse(text) as {
      packages?: Record<string, { version?: string }>;
      dependencies?: Record<string, { version?: string }>;
    };
    return (
      (app ? lock.packages?.[`${app}/node_modules/next`]?.version : undefined) ??
      lock.packages?.['node_modules/next']?.version ??
      lock.dependencies?.next?.version ??
      null
    );
  } catch {
    return null;
  }
}

/** The `next` version pnpm resolved for one workspace importer (`apps/web`). */
function fromPnpmImporter(text: string, importer: string): string | null {
  const lines = text.split(/\r?\n/);
  const start = lines.findIndex((l) => {
    const m = /^ {2}(['"]?)(.+?)\1:\s*$/.exec(l);
    return m?.[2] === importer;
  });
  if (start === -1) return null;
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i++) {
    const l = lines[i] ?? '';
    if (/^\S/.test(l) || /^ {2}\S/.test(l)) {
      end = i;
      break;
    }
  }
  return fromPnpmLock(lines.slice(start, end).join('\n'));
}

function fromPnpmLock(text: string): string | null {
  // importers:
  //   .:
  //     dependencies:
  //       next:
  //         specifier: 15.1.0
  //         version: 15.1.0(react-dom@19.0.0(react@19.0.0))(react@19.0.0)
  const importer = /\n\s+next:\s*\n\s+specifier:[^\n]*\n\s+version:\s*'?(\d[^\s('"]*)/.exec(text);
  if (importer?.[1]) return importer[1];
  // Older lockfile formats: `/next@14.1.0:` or `/next/14.1.0:`
  const pkg = /^\s+'?\/next[@/](\d[^:('"\s]*)/m.exec(text);
  return pkg?.[1] ?? null;
}

function fromYarnLock(text: string): string | null {
  const match = /^"?next@[^\n]*:\s*\n\s+version:?\s+"?([^"\n]+)"?/m.exec(text);
  return match?.[1]?.trim() ?? null;
}

/** Best-effort detection of the `next` version a project actually runs. */
export function detectNextVersion(ctx: ProjectContext): NextVersionInfo | null {
  const declaredRange = ctx.declaredNextRange;
  const declaredFile = 'package.json';

  const installedText = ctx.readTextUp('node_modules/next/package.json');
  if (installedText) {
    try {
      const version = (JSON.parse(installedText) as { version?: string }).version;
      // A copy hoisted to the workspace root may belong to another app: it must fit our range.
      const hoisted = ctx.readText('node_modules/next/package.json') === null;
      if (version && semver.valid(version) && (!hoisted || fitsRange(version, declaredRange))) {
        return { version, source: 'installed', file: declaredFile, declaredRange };
      }
    } catch {
      // fall through to lockfiles
    }
  }

  // In a monorepo the lockfile lives at the workspace root and covers every app, so use this
  // app's importer / nested install, and reject versions its declared range does not allow.
  const app = ctx.workspaceRoot ? relative(ctx.workspaceRoot, ctx.root).split(sep).join('/') : null;
  const lockfiles: [NextVersionInfo['source'], (text: string) => string | null][] = [
    ['package-lock.json', (t) => fromPackageLock(t, app ?? undefined)],
    ['pnpm-lock.yaml', (t) => (app ? fromPnpmImporter(t, app) : fromPnpmLock(t))],
    ['yarn.lock', fromYarnLock],
  ];
  for (const [file, extract] of lockfiles) {
    const text = ctx.readTextUp(file);
    if (!text) continue;
    const version = extract(text);
    if (!version || !semver.valid(version)) continue;
    if (app && !fitsRange(version, declaredRange)) continue;
    // The lockfile sits at the workspace root, so findings point at the app's package.json.
    return {
      version,
      source: file,
      file: declaredRange || app ? declaredFile : file,
      declaredRange,
    };
  }

  if (declaredRange && semver.validRange(declaredRange)) {
    const min = semver.minVersion(declaredRange);
    if (min) return { version: min.version, source: 'declared', file: declaredFile, declaredRange };
  }
  return null;
}

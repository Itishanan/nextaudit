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

function fromPackageLock(text: string): string | null {
  try {
    const lock = JSON.parse(text) as {
      packages?: Record<string, { version?: string }>;
      dependencies?: Record<string, { version?: string }>;
    };
    return (
      lock.packages?.['node_modules/next']?.version ?? lock.dependencies?.next?.version ?? null
    );
  } catch {
    return null;
  }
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

  const installedText = ctx.readText('node_modules/next/package.json');
  if (installedText) {
    try {
      const version = (JSON.parse(installedText) as { version?: string }).version;
      if (version && semver.valid(version)) {
        return { version, source: 'installed', file: declaredFile, declaredRange };
      }
    } catch {
      // fall through to lockfiles
    }
  }

  const lockfiles = [
    ['package-lock.json', fromPackageLock],
    ['pnpm-lock.yaml', fromPnpmLock],
    ['yarn.lock', fromYarnLock],
  ] as const;
  for (const [file, extract] of lockfiles) {
    const text = ctx.readText(file);
    if (!text) continue;
    const version = extract(text);
    if (version && semver.valid(version)) {
      return { version, source: file, file: declaredRange ? declaredFile : file, declaredRange };
    }
  }

  if (declaredRange && semver.validRange(declaredRange)) {
    const min = semver.minVersion(declaredRange);
    if (min) return { version: min.version, source: 'declared', file: declaredFile, declaredRange };
  }
  return null;
}

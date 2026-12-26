import { execFileSync } from 'node:child_process';
import type { Finding } from './types.js';

export class ChangedSinceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ChangedSinceError';
  }
}

function git(root: string, args: string[]): string {
  try {
    return execFileSync('git', ['-C', root, ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: 64 * 1024 * 1024,
    });
  } catch (error) {
    const err = error as NodeJS.ErrnoException & { stderr?: string | Buffer };
    if (err.code === 'ENOENT') throw new ChangedSinceError('--changed-since requires git on PATH');
    const detail = String(err.stderr ?? '').trim() || err.message;
    throw new ChangedSinceError(detail);
  }
}

const splitNul = (out: string): string[] => out.split('\0').filter(Boolean);

/**
 * Files under `root` (relative to it, `/`-separated) that differ from `ref`: committed changes
 * since the merge-base of `ref` and HEAD, plus uncommitted and untracked (non-ignored) files.
 */
export function changedFilesSince(root: string, ref: string): Set<string> {
  if (ref === '' || ref.startsWith('-')) {
    throw new ChangedSinceError('--changed-since requires a git ref (branch, tag or commit)');
  }
  let inside: string;
  try {
    inside = git(root, ['rev-parse', '--is-inside-work-tree']).trim();
  } catch (error) {
    throw new ChangedSinceError(
      `--changed-since needs a git work tree, but ${root} is not in one (${(error as Error).message})`,
    );
  }
  if (inside !== 'true') {
    throw new ChangedSinceError(`--changed-since needs a git work tree, but ${root} is not in one`);
  }
  try {
    git(root, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`]);
  } catch {
    throw new ChangedSinceError(
      `--changed-since: unknown git ref "${ref}" (in a shallow CI checkout, fetch it first, e.g. fetch-depth: 0)`,
    );
  }
  const files = new Set<string>();
  const diffArgs = ['diff', '--name-only', '-z', '--relative', '--diff-filter=ACMR'];
  let committed: string;
  try {
    committed = git(root, [...diffArgs, `${ref}...HEAD`, '--']);
  } catch (error) {
    const shallow = git(root, ['rev-parse', '--is-shallow-repository']).trim() === 'true';
    throw new ChangedSinceError(
      `--changed-since: cannot compare "${ref}" with HEAD (${(error as Error).message})` +
        (shallow ? '; this is a shallow clone, fetch more history (e.g. fetch-depth: 0)' : ''),
    );
  }
  for (const f of splitNul(committed)) files.add(f);
  for (const f of splitNul(git(root, [...diffArgs, 'HEAD', '--']))) files.add(f);
  for (const f of splitNul(git(root, ['ls-files', '-z', '--others', '--exclude-standard']))) {
    files.add(f);
  }
  return files;
}

/** Keep only findings located in one of the changed files. */
export function filterChanged(findings: Finding[], changed: Set<string>): Finding[] {
  return findings.filter((f) => changed.has(f.file.replace(/\\/g, '/')));
}

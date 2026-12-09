import semver from 'semver';
import data from '../advisories.json';
import { detectNextVersion } from '../next-version.js';
import { SEVERITY_RANK, type RawFinding, type Rule, type Severity } from '../types.js';

export interface Advisory {
  ghsa: string;
  cve: string | null;
  severity: Severity;
  summary: string;
  url: string;
  publishedAt: string;
  vulnerable: { range: string; patched: string | null }[];
}

export const ADVISORIES = data.advisories as Advisory[];
export const ADVISORIES_GENERATED_AT: string = data.generatedAt;

/** GitHub ranges look like `>= 13.0.0, < 13.5.9`; node-semver wants `>=13.0.0 <13.5.9`. */
export function toSemverRange(ghRange: string): string {
  return ghRange
    .split(',')
    .map((part) => part.trim().replace(/^(>=|<=|>|<|=)\s*/, '$1'))
    .join(' ');
}

function affects(advisory: Advisory, version: string): boolean {
  return advisory.vulnerable.some((v) =>
    semver.satisfies(version, toSemverRange(v.range), { includePrerelease: true }),
  );
}

/** Advisories that affect a specific `next` version, most severe first. */
export function advisoriesFor(version: string, advisories: Advisory[] = ADVISORIES): Advisory[] {
  if (!semver.valid(version)) return [];
  return advisories
    .filter((a) => affects(a, version))
    .sort(
      (a, b) =>
        SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
        Number(Boolean(b.cve)) - Number(Boolean(a.cve)) ||
        b.publishedAt.localeCompare(a.publishedAt),
    );
}

/** Smallest released version above `version` that no known advisory affects. */
export function minimumSafeVersion(
  version: string,
  advisories: Advisory[] = ADVISORIES,
): string | null {
  const candidates = [
    ...new Set(
      advisories.flatMap((a) =>
        a.vulnerable
          .map((v) => v.patched)
          .filter(
            (p): p is string =>
              p !== null && semver.valid(p) !== null && semver.prerelease(p) === null,
          ),
      ),
    ),
  ]
    .filter((p) => semver.gt(p, version))
    .sort(semver.compare);
  return candidates.find((c) => advisoriesFor(c, advisories).length === 0) ?? null;
}

function label(a: Advisory): string {
  return a.cve ? `${a.cve} (${a.ghsa})` : a.ghsa;
}

export const vulnerableNextVersion: Rule = {
  id: 'NA006',
  name: 'vulnerable-next-version',
  title: 'Next.js version with known vulnerabilities',
  severity: 'high',
  description:
    'The installed (or declared) `next` version is inside the vulnerable range of one or more reviewed GitHub Security Advisories, such as the CVE-2025-29927 middleware authorization bypass.',
  fix: 'Upgrade `next` to a patched release.',
  run(ctx) {
    const detected = detectNextVersion(ctx);
    if (!detected) return [];
    const matched = advisoriesFor(detected.version);
    if (matched.length === 0) return [];

    const counts = new Map<Severity, number>();
    for (const a of matched) counts.set(a.severity, (counts.get(a.severity) ?? 0) + 1);
    const breakdown = (['critical', 'high', 'medium', 'low'] as const)
      .filter((s) => counts.has(s))
      .map((s) => `${counts.get(s)} ${s}`)
      .join(', ');
    const top = matched[0] as Advisory;
    const examples = matched.slice(0, 2).map(label).join(', ');

    const isRange =
      detected.source === 'declared' && semver.valid(detected.declaredRange ?? '') === null;
    const origin =
      detected.source === 'installed'
        ? 'installed'
        : detected.source === 'declared'
          ? isRange
            ? `lowest version allowed by "${detected.declaredRange}" — add a lockfile for an exact result`
            : 'package.json'
          : detected.source;

    const safe = minimumSafeVersion(detected.version);
    const fix = safe
      ? `Upgrade next to ${safe} or later (the lowest version with no known advisories in nextaudit's database, updated ${ADVISORIES_GENERATED_AT}), e.g. \`npm install next@${safe}\`.`
      : 'Upgrade next to the latest release; no version above this one is free of known advisories yet.';

    const severity = top.severity;
    const plural = matched.length === 1 ? 'advisory' : 'advisories';
    const file = detected.file;
    const finding: RawFinding = {
      file,
      line: ctx.lineContaining(file, file === 'package.json' ? /"next"\s*:/ : /next/),
      column: 1,
      severity,
      message: `next@${detected.version} (${origin}) is affected by ${matched.length} known ${plural} (${breakdown}), including ${examples} — "${top.summary}"`,
      fix,
    };
    return [finding];
  },
};

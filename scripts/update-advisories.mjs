#!/usr/bin/env node
// Regenerates src/advisories.json from the GitHub Advisory Database (reviewed advisories only).
//
//   GITHUB_TOKEN=$(gh auth token) npm run advisories:update
//
// The token is optional but avoids the low unauthenticated rate limit.
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const OUT = fileURLToPath(new URL('../src/advisories.json', import.meta.url));
const API =
  'https://api.github.com/advisories?ecosystem=npm&affects=next&type=reviewed&per_page=100';

async function fetchAll(url) {
  const headers = {
    accept: 'application/vnd.github+json',
    'x-github-api-version': '2022-11-28',
    'user-agent': 'nextaudit-advisory-updater',
  };
  if (process.env.GITHUB_TOKEN) headers.authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  const items = [];
  let next = url;
  while (next) {
    const res = await fetch(next, { headers });
    if (!res.ok) throw new Error(`GitHub API ${res.status}: ${await res.text()}`);
    items.push(...(await res.json()));
    const link = res.headers.get('link') ?? '';
    next = /<([^>]+)>;\s*rel="next"/.exec(link)?.[1] ?? null;
  }
  return items;
}

const raw = await fetchAll(API);
const advisories = raw
  .filter((a) => !a.withdrawn_at)
  .map((a) => ({
    ghsa: a.ghsa_id,
    cve: a.cve_id ?? null,
    severity: a.severity === 'moderate' ? 'medium' : a.severity,
    summary: a.summary.trim(),
    url: a.html_url,
    publishedAt: a.published_at.slice(0, 10),
    vulnerable: a.vulnerabilities
      .filter((v) => v.package?.ecosystem === 'npm' && v.package?.name === 'next')
      .map((v) => ({
        range: v.vulnerable_version_range,
        patched: v.first_patched_version ?? null,
      })),
  }))
  .filter((a) => a.vulnerable.length > 0)
  .sort((a, b) => b.publishedAt.localeCompare(a.publishedAt) || a.ghsa.localeCompare(b.ghsa));

const data = {
  source: 'GitHub Advisory Database — https://github.com/advisories?query=ecosystem%3Anpm+next',
  generatedAt: new Date().toISOString().slice(0, 10),
  advisories,
};
writeFileSync(OUT, `${JSON.stringify(data, null, 2)}\n`);
console.log(`Wrote ${advisories.length} advisories to ${OUT}`);

import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { audit } from '../src/audit.js';
import { rules } from '../src/rules/index.js';
import { fixture } from './helpers.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const read = (rel: string): string => readFileSync(join(ROOT, rel), 'utf8');
const readme = read('README.md');
const changelog = read('CHANGELOG.md');

describe('rule documentation', () => {
  it('registers rules with unique, sequential ids and names', () => {
    const ids = rules.map((r) => r.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(new Set(rules.map((r) => r.name)).size).toBe(rules.length);
    expect(ids).toEqual(ids.map((_, i) => `NA${String(i + 1).padStart(3, '0')}`));
  });

  describe.each(rules.map((r) => [r.id, r] as const))('%s', (id, rule) => {
    const docsPath = `docs/rules/${id}.md`;

    it('has a docs page titled with its id and name', () => {
      expect(existsSync(join(ROOT, docsPath))).toBe(true);
      expect(read(docsPath).split(/\r?\n/)[0]).toBe(`# ${id} · ${rule.name}`);
    });

    it('docs page has the standard sections', () => {
      const doc = read(docsPath);
      for (const heading of [
        '## What it detects',
        '## Why it matters',
        '## Suppressing',
        '## References',
      ]) {
        expect(doc, `${docsPath} is missing "${heading}"`).toMatch(
          new RegExp(`^${heading}\\s*$`, 'm'),
        );
      }
      expect(doc).toMatch(/^\| \*\*Severity\*\* \|/m);
      expect(doc).toMatch(/^## (Example|Fix)/m);
    });

    it("docs page names the rule's default severity", () => {
      const row = read(docsPath)
        .split(/\r?\n/)
        .find((line) => line.startsWith('| **Severity**'));
      expect(row).toBeDefined();
      // NA006 derives its severity from the advisory; all others state their default.
      if (id === 'NA006') expect(row).toMatch(/advisory/i);
      else expect(row).toMatch(new RegExp(`\\b${rule.severity}\\b`));
    });

    it('is listed in the README rules table, linking to an existing page', () => {
      const tableRow = new RegExp(
        `^\\|\\s*\\[${id}\\]\\(\\./docs/rules/${id}\\.md\\)\\s*\\|\\s*\`${rule.name}\`\\s*\\|`,
        'm',
      );
      expect(readme).toMatch(tableRow);
      expect(existsSync(join(ROOT, docsPath))).toBe(true);
    });

    it('is mentioned in the changelog', () => {
      expect(changelog).toContain(id);
    });
  });
});

describe('fixture coverage', () => {
  it('vulnerable-app triggers every rule at least once', async () => {
    const { findings } = await audit(fixture('vulnerable-app'), {});
    const hit = new Set(findings.map((f) => f.ruleId));
    const missing = rules.map((r) => r.id).filter((id) => !hit.has(id));
    expect(missing).toEqual([]);
  });

  it('clean-app triggers no rule', async () => {
    const { findings } = await audit(fixture('clean-app'), {});
    expect(findings.map((f) => `${f.ruleId} ${f.file}:${f.line}`)).toEqual([]);
  });
});

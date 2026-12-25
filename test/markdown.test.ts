import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { main } from '../src/cli-main.js';
import {
  MARKDOWN_MAX_ROWS,
  codeSpan,
  escapeMarkdown,
  formatMarkdown,
} from '../src/reporters/markdown.js';
import { rules } from '../src/rules/index.js';
import type { AuditResult, Finding } from '../src/types.js';
import { fixture } from './helpers.js';

const VULNERABLE = fixture('vulnerable-app');
const CLEAN = fixture('clean-app');

function finding(over: Partial<Finding> = {}): Finding {
  return {
    ruleId: 'NA001',
    ruleName: 'server-action-no-auth',
    severity: 'high',
    message: 'Server action has no auth check',
    file: 'app/actions.ts',
    line: 3,
    column: 1,
    fix: 'Add an auth check',
    docsUrl: 'https://example.test/NA001',
    ...over,
  };
}

function result(findings: Finding[], over: Partial<AuditResult> = {}): AuditResult {
  return {
    root: '/x',
    findings,
    filesScanned: 4,
    suppressed: 0,
    nextVersion: '14.2.0',
    warnings: [],
    durationMs: 1,
    failOn: 'high',
    ...over,
  };
}

describe('markdown helpers', () => {
  it('escapes table and markup characters and flattens newlines', () => {
    expect(escapeMarkdown('a | b\nc')).toBe('a \\| b c');
    expect(escapeMarkdown('<img src=x onerror=1>')).toBe('&lt;img src=x onerror=1&gt;');
    expect(escapeMarkdown('[x](http://e.test) *b* _i_ `c`')).toBe(
      '\\[x\\]\\(http&#58;//e.test\\) \\*b\\* \\_i\\_ \\`c\\`',
    );
    expect(escapeMarkdown('&amp;')).toBe('&amp;amp;');
  });

  it('builds code spans that backticks and pipes cannot break out of', () => {
    expect(codeSpan('a.ts')).toBe('`a.ts`');
    expect(codeSpan('a`b.ts')).toBe('``a`b.ts``');
    expect(codeSpan('`a`')).toBe('`` `a` ``');
    expect(codeSpan('a|b')).toBe('`a\\|b`');
    expect(codeSpan('')).toBe('``');
    expect(escapeMarkdown('')).toBe('');
    expect(codeSpan('a\nb')).toBe('`a b`');
  });
});

describe('formatMarkdown', () => {
  it('reports a clean scan', () => {
    const md = formatMarkdown(result([]), rules);
    expect(md).toContain('## nextaudit security report');
    expect(md).toContain('No issues found');
    expect(md).not.toContain('| Severity');
    expect(md).not.toContain('<details>');
  });

  it('renders a severity breakdown, sorted table and one how-to-fix entry per rule', () => {
    const md = formatMarkdown(
      result([
        finding({ severity: 'low', ruleId: 'NA010', file: 'z.ts', line: 1 }),
        finding({ severity: 'critical', ruleId: 'NA002', file: 'b.ts', line: 9 }),
        finding({ file: 'a.ts', line: 2 }),
        finding({ file: 'a.ts', line: 1 }),
      ]),
      rules,
    );
    expect(md).toContain('**4 issues**');
    expect(md).toContain('**4 issues** — 🟣 1 critical · 🔴 2 high · 🔵 1 low');
    const rows = md.split('\n').filter((l) => l.startsWith('| ') && !l.startsWith('| ---'));
    expect(rows[0]).toContain('Severity');
    expect(rows[1]).toContain('critical');
    expect(rows[2]).toContain('`a.ts:1`');
    expect(rows[3]).toContain('`a.ts:2`');
    expect(rows[4]).toContain('low');
    expect(md.match(/^- `NA\d+`/gm)).toHaveLength(3);
    expect(md).toContain('<details><summary>How to fix</summary>');
    expect(md).toContain('([docs](https://example.test/NA001))');
  });

  it('uses singular wording for one issue', () => {
    expect(formatMarkdown(result([finding()]), rules)).toContain('**1 issue**');
  });

  it('neutralises hostile text coming from scanned code', () => {
    const md = formatMarkdown(
      result([
        finding({
          message: 'x | y <script>alert(1)</script>\n| injected | row |',
          file: 'a|b`c.ts',
        }),
      ]),
      rules,
    );
    expect(md).not.toContain('<script>');
    const rows = md.split('\n').filter((l) => l.startsWith('| ') && !l.startsWith('| ---'));
    expect(rows).toHaveLength(2); // header + exactly one finding row
    expect(rows[1]).toContain('``a\\|b`c.ts:3``');
    expect(rows[1]).toContain('\\| injected \\| row \\|');
  });

  it('only links https docs URLs and escapes @mentions, auto-links and bidi characters', () => {
    const bad = formatMarkdown(
      result([
        finding({ docsUrl: 'javascript:alert(1)' }),
        finding({ docsUrl: 'x) <b>', line: 9 }),
      ]),
      rules,
    );
    expect(bad).not.toContain('](');
    const good = formatMarkdown(result([finding({ docsUrl: 'https://e.test/a(b)' })]), rules);
    expect(good).not.toContain('](');
    const md = formatMarkdown(
      result([finding({ message: 'ping @org/team http://evil.test :smile: \u202Eevil\u0007' })]),
      rules,
    );
    expect(md).toContain('ping &#64;org/team http&#58;//evil.test &#58;smile&#58; evil');
    // eslint-disable-next-line no-control-regex
    expect(md).not.toMatch(/[\u202e\u0007]/);
  });

  it('shortens very long messages', () => {
    const md = formatMarkdown(result([finding({ message: 'x'.repeat(5000) })]), rules);
    expect(md.length).toBeLessThan(3000);
    expect(md).toContain('…');
  });

  it('does not claim a clean bill of health when files failed to parse', () => {
    const md = formatMarkdown(result([], { warnings: ['could not parse a.ts'] }), rules);
    expect(md).not.toContain('✅');
    expect(md).toContain('1 warning(s)');
    expect(md).toContain('could not parse a.ts');
  });

  it('truncates long reports', () => {
    const many = Array.from({ length: MARKDOWN_MAX_ROWS + 7 }, (_, i) => finding({ line: i + 1 }));
    const md = formatMarkdown(result(many), rules);
    const rows = md.split('\n').filter((l) => l.startsWith('| ') && !l.startsWith('| ---'));
    expect(rows).toHaveLength(MARKDOWN_MAX_ROWS + 1);
    expect(md).toContain('…and 7 more');
  });

  it('mentions suppressed, baselined and warnings in the footer', () => {
    const md = formatMarkdown(
      result([], { suppressed: 2, baselined: 3, warnings: ['could not parse a.ts'] }),
      rules,
    );
    expect(md).toContain('2 suppressed');
    expect(md).toContain('3 hidden by baseline');
    expect(md).toContain('1 warning(s)');
  });
});

describe('cli --format', () => {
  let stdout = '';
  let stderr = '';
  beforeEach(() => {
    stdout = '';
    stderr = '';
    vi.spyOn(process.stdout, 'write').mockImplementation((c: string | Uint8Array) => {
      stdout += String(c);
      return true;
    });
    vi.spyOn(process.stderr, 'write').mockImplementation((c: string | Uint8Array) => {
      stderr += String(c);
      return true;
    });
  });
  afterEach(() => vi.restoreAllMocks());

  it('prints markdown and keeps the --fail-on exit code', async () => {
    expect(await main([VULNERABLE, '--format', 'markdown'])).toBe(1);
    expect(stdout).toContain('## nextaudit security report');
    expect(stdout).toContain('| Severity | Rule | Location | Message |');
    expect(stdout).not.toContain('\u001b[');
  });

  it('exits 0 with a clean markdown report', async () => {
    expect(await main([CLEAN, '--format', 'markdown'])).toBe(0);
    expect(stdout).toContain('No issues found');
  });

  it('accepts --format json|sarif|pretty and the --json alias together with the same format', async () => {
    await main([CLEAN, '--format', 'json']);
    expect(JSON.parse(stdout).tool).toBe('nextaudit');
    stdout = '';
    await main([CLEAN, '--format', 'sarif']);
    expect(JSON.parse(stdout).version).toBe('2.1.0');
    stdout = '';
    expect(await main([CLEAN, '--format', 'pretty', '--no-color'])).toBe(0);
    expect(stdout).toContain('No issues found');
    stdout = '';
    expect(await main([CLEAN, '--json', '--format', 'json'])).toBe(0);
    expect(JSON.parse(stdout).tool).toBe('nextaudit');
  });

  it('supports --format=markdown, -o without ANSI codes, and errors on a missing value', async () => {
    const out = join(mkdtempSync(join(tmpdir(), 'na-md-')), 'r.md');
    expect(await main([VULNERABLE, '--format=markdown', '-o', out])).toBe(1);
    const file = readFileSync(out, 'utf8');
    expect(file).toContain('## nextaudit security report');
    expect(file).not.toContain('\u001b[');
    expect(await main([CLEAN, '--format'])).toBe(2);
  });

  it('rejects unknown and conflicting formats with exit 2', async () => {
    expect(await main([CLEAN, '--format', 'xml'])).toBe(2);
    expect(stderr).toContain('--format must be one of pretty, json, sarif, markdown');
    stderr = '';
    expect(await main([CLEAN, '--json', '--format', 'markdown'])).toBe(2);
    expect(stderr).toContain('mutually exclusive');
    stderr = '';
    expect(await main([CLEAN, '--json', '--sarif'])).toBe(2);
    expect(await main([CLEAN, '--format', 'pretty', '--json'])).toBe(2);
    expect(await main([CLEAN, '--baseline-write', '--format', 'markdown'])).toBe(2);
  });
});

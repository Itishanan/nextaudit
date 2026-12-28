import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { audit } from '../src/audit.js';
import { main } from '../src/cli-main.js';
import { REQUIRED_HEADERS, suggestHeaders } from '../src/rules/na004-missing-security-headers.js';
import { suggestJsonEscape } from '../src/rules/na005-dangerous-html.js';
import { suggestRename } from '../src/rules/na002-public-env-secret.js';
import { findingsFor, makeProject } from './helpers.js';

const PKG = JSON.stringify({ dependencies: { next: '15.5.29' } });

let stdout = '';
let stderr = '';
beforeEach(() => {
  stdout = '';
  stderr = '';
  vi.spyOn(process.stdout, 'write').mockImplementation((chunk: string | Uint8Array) => {
    stdout += String(chunk);
    return true;
  });
  vi.spyOn(process.stderr, 'write').mockImplementation((chunk: string | Uint8Array) => {
    stderr += String(chunk);
    return true;
  });
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe('NA004 suggestions', () => {
  it('suggests only the missing entries when headers() exists', async () => {
    const [f] = await findingsFor('NA004', {
      'package.json': PKG,
      'next.config.js': `module.exports = { async headers() { return [{ source: '/(.*)', headers: [
        { key: 'X-Content-Type-Options', value: 'nosniff' },
        { key: 'Referrer-Policy', value: 'no-referrer' },
        { key: 'Strict-Transport-Security', value: 'max-age=1' },
        { key: 'X-Frame-Options', value: 'DENY' },
      ] }]; } };`,
    });
    expect(f?.suggestion).toContain("{ key: 'Content-Security-Policy'");
    expect(f?.suggestion).toContain("headers array returned for source '/(.*)'");
    expect(f?.suggestion).not.toContain('X-Frame-Options');
    expect(f?.suggestion).not.toContain('Strict-Transport-Security');
  });

  it('suggests a headers() method for a config without one', async () => {
    const [f] = await findingsFor('NA004', {
      'package.json': PKG,
      'next.config.mjs': 'export default { reactStrictMode: true };',
    });
    expect(f?.suggestion).toContain('async headers() {');
    expect(f?.suggestion).toContain("source: '/(.*)'");
    expect(f?.suggestion).not.toContain('import type');
  });

  it('suggests a full next.config.mjs when there is no config file', async () => {
    const [f] = await findingsFor('NA004', { 'package.json': PKG });
    expect(f?.suggestion).toContain("/** @type {import('next').NextConfig} */");
    expect(f?.suggestion).toContain('export default nextConfig;');
  });

  it('every suggested header satisfies its own requirement', () => {
    const text = suggestHeaders(REQUIRED_HEADERS, 'new-file');
    const strings = new Set<string>();
    for (const m of text.matchAll(/key: '([^']+)'/g)) strings.add((m[1] ?? '').toLowerCase());
    const joined = text.toLowerCase();
    for (const req of REQUIRED_HEADERS) expect(req.anyOf(strings, joined), req.name).toBe(true);
  });

  it('applying the suggested file silences the rule', async () => {
    const [f] = await findingsFor('NA004', { 'package.json': PKG });
    const root = makeProject({ 'package.json': PKG, 'next.config.mjs': f?.suggestion ?? '' });
    const result = await audit(root);
    expect(result.findings.filter((x) => x.ruleId === 'NA004')).toEqual([]);
  });

  it('applying the suggested method silences the rule', async () => {
    const [f] = await findingsFor('NA004', {
      'package.json': PKG,
      'next.config.mjs': 'export default {};',
    });
    const method = (f?.suggestion ?? '').split('\n').slice(1).join('\n');
    const root = makeProject({
      'package.json': PKG,
      'next.config.mjs': `export default {\n${method}\n};`,
    });
    const result = await audit(root);
    expect(result.findings.filter((x) => x.ruleId === 'NA004')).toEqual([]);
  });
});

describe('NA002 suggestions', () => {
  it('suggests a rename in env files without printing the value', async () => {
    const [f] = await findingsFor('NA002', {
      'package.json': PKG,
      '.env.local': 'NEXT_PUBLIC_API_SECRET=hunter2-super-secret\n',
    });
    expect(f?.suggestion).toBe(suggestRename('NEXT_PUBLIC_API_SECRET'));
    expect(f?.suggestion).toBe('- NEXT_PUBLIC_API_SECRET\n+ API_SECRET');
    expect(f?.suggestion).not.toContain('hunter2');
  });

  it('suggests a rename for code references', async () => {
    const [f] = await findingsFor('NA002', {
      'package.json': PKG,
      'app/lib.ts': 'export const k = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;',
    });
    expect(f?.suggestion).toBe('- NEXT_PUBLIC_STRIPE_SECRET_KEY\n+ STRIPE_SECRET_KEY');
  });

  it('does not overwrite a variable that already exists', async () => {
    const [f] = await findingsFor('NA002', {
      'package.json': PKG,
      '.env': 'NEXT_PUBLIC_API_SECRET=aaaaaaaa\n',
      '.env.local': 'API_SECRET=bbbbbbbb\n',
    });
    expect(f?.suggestion).toContain('API_SECRET is already defined');
    expect(f?.suggestion).not.toContain('+ API_SECRET');
    expect(f?.suggestion).not.toContain('aaaaaaaa');
  });

  it('asks for a descriptive name instead of a generic one', () => {
    expect(suggestRename('NEXT_PUBLIC_TOKEN')).toContain('+ SERVICE_TOKEN');
    expect(suggestRename('NEXT_PUBLIC_NEXT_PUBLIC_X')).toContain('Pick a descriptive');
    expect(suggestRename('NEXT_PUBLIC_')).toContain('Pick a descriptive');
  });

  it('covers destructuring and bracket access with the same name patch', async () => {
    const found = await findingsFor('NA002', {
      'package.json': PKG,
      'a.ts': 'const { NEXT_PUBLIC_DB_PASSWORD } = process.env;',
      'b.ts': "export const x = process.env['NEXT_PUBLIC_DB_PASSWORD'];",
    });
    expect(found).toHaveLength(2);
    for (const f of found) expect(f.suggestion).toBe('- NEXT_PUBLIC_DB_PASSWORD\n+ DB_PASSWORD');
  });

  it('has no suggestion on rules without one', async () => {
    const [f] = await findingsFor('NA010', {
      'package.json': PKG,
      'next.config.js': 'module.exports = { productionBrowserSourceMaps: true };',
    });
    expect(f).toBeDefined();
    expect(f?.suggestion).toBeUndefined();
  });
});

describe('--fix', () => {
  const files = {
    'package.json': PKG,
    '.env': 'NEXT_PUBLIC_DB_PASSWORD=abc123def456\n',
    'next.config.js': 'module.exports = {};',
  };

  it('is off by default: no suggestions in json or pretty output', async () => {
    const root = makeProject(files);
    await main([root, '--json', '--fail-on', 'none']);
    expect(stdout).not.toContain('suggestion');
    stdout = '';
    await main([root, '--no-color', '--fail-on', 'none']);
    expect(stdout).not.toContain('Suggested patch');
  });

  it('prints patches in pretty output', async () => {
    const root = makeProject(files);
    expect(await main([root, '--fix', '--no-color', '--fail-on', 'none'])).toBe(0);
    expect(stdout).toContain('Suggested patch:');
    expect(stdout).toContain('+ DB_PASSWORD');
    expect(stdout).toContain("{ key: 'Content-Security-Policy'");
    expect(stdout).not.toContain('abc123def456');
  });

  it('adds suggestion to json findings', async () => {
    const root = makeProject(files);
    await main([root, '--fix', '--json', '--fail-on', 'none']);
    const parsed = JSON.parse(stdout) as { findings: { ruleId: string; suggestion?: string }[] };
    const na002 = parsed.findings.find((f) => f.ruleId === 'NA002');
    expect(na002?.suggestion).toContain('+ DB_PASSWORD');
  });

  it('adds a suggested patches section to markdown', async () => {
    const root = makeProject(files);
    await main([root, '--fix', '--format', 'markdown', '--fail-on', 'none']);
    expect(stdout).toContain('<summary>Suggested patches</summary>');
    expect(stdout).toContain('```diff');
    stdout = '';
    await main([root, '--format', 'markdown', '--fail-on', 'none']);
    expect(stdout).not.toContain('Suggested patches');
  });

  it('only patches findings that survive --baseline and leaves fingerprints alone', async () => {
    const root = makeProject(files);
    const baseFile = `${root}/base.json`;
    await main([root, '--baseline-write', '--baseline-file', baseFile]);
    const { readFileSync } = await import('node:fs');
    const before = readFileSync(baseFile, 'utf8');
    stdout = '';
    expect(await main([root, '--fix', '--baseline', baseFile, '--no-color'])).toBe(0);
    expect(stdout).not.toContain('Suggested patch');
    expect(before).not.toContain('suggestion');
  });

  it('caps markdown patches and says so', async () => {
    const env = Array.from({ length: 12 }, (_, i) => `NEXT_PUBLIC_SECRET_${i}=abcdefgh\n`).join('');
    const root = makeProject({
      'package.json': PKG,
      '.env': env,
      'next.config.js': 'module.exports={}',
    });
    await main([root, '--fix', '--format', 'markdown', '--fail-on', 'none']);
    expect(stdout.match(/```diff/g)).toHaveLength(10);
    expect(stdout).toMatch(/…and \d+ more patches/);
  });

  it('never modifies files', async () => {
    const { readFileSync } = await import('node:fs');
    const root = makeProject(files);
    await main([root, '--fix', '--fail-on', 'none']);
    expect(readFileSync(`${root}/.env`, 'utf8')).toBe(files['.env']);
  });

  it('is rejected with sarif and --baseline-write', async () => {
    const root = makeProject(files);
    expect(await main([root, '--fix', '--sarif'])).toBe(2);
    expect(stderr).toContain('--fix works with');
    stderr = '';
    expect(await main([root, '--fix', '--baseline-write'])).toBe(2);
    expect(stderr).toContain('--fix works with');
  });

  it('does not change the exit code', async () => {
    const root = makeProject(files);
    expect(await main([root, '--fix', '--no-color'])).toBe(1);
  });
});

describe('NA005 suggestions', () => {
  const jsx = (body: string) =>
    `${body}\nexport function C({ post }) { return <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON_EXPR }} />; }`;

  it('suggests escaping `<` on a JSON.stringify call', async () => {
    const [f] = await findingsFor('NA005', {
      'package.json': PKG,
      'c.tsx': jsx('').replace('JSON_EXPR', 'JSON.stringify(post)'),
    });
    expect(f?.suggestion).toBe(
      "- JSON.stringify(post)\n+ JSON.stringify(post).replace(/</g, '\\\\u003c')",
    );
  });

  it('names the line when the call is bound to a variable elsewhere', async () => {
    const [f] = await findingsFor('NA005', {
      'package.json': PKG,
      'c.tsx': jsx('const json = JSON.stringify({ a: 1 });').replace('JSON_EXPR', 'json'),
    });
    expect(f?.suggestion).toBe(
      "line 1:\n- JSON.stringify({ a: 1 })\n+ JSON.stringify({ a: 1 }).replace(/</g, '\\\\u003c')",
    );
  });

  it('suggests only the suffix for a multi-line call', async () => {
    const [f] = await findingsFor('NA005', {
      'package.json': PKG,
      'c.tsx': jsx('').replace('JSON_EXPR', 'JSON.stringify({\n a: post,\n })'),
    });
    expect(f?.suggestion).toContain('Append .replace(/</g');
    expect(f?.suggestion).not.toContain('- JSON');
  });

  it('applying the patch silences the rule', async () => {
    const [f] = await findingsFor('NA005', {
      'package.json': PKG,
      'c.tsx': jsx('').replace('JSON_EXPR', 'JSON.stringify(post)'),
    });
    const patched = (f?.suggestion ?? '')
      .split('\n')
      .find((l) => l.startsWith('+ '))
      ?.slice(2);
    const root = makeProject({
      'package.json': PKG,
      'c.tsx': jsx('').replace('JSON_EXPR', patched ?? ''),
    });
    const result = await audit(root);
    expect(result.findings.filter((x) => x.ruleId === 'NA005')).toEqual([]);
  });

  it('gives no suggestion for plain unsanitized HTML', async () => {
    const [f] = await findingsFor('NA005', {
      'package.json': PKG,
      'c.tsx': jsx('').replace('JSON_EXPR', 'post.body'),
    });
    expect(f?.suggestion).toBeUndefined();
  });

  it('patches a JSON.stringify inside a template literal', async () => {
    const [f] = await findingsFor('NA005', {
      'package.json': PKG,
      'c.tsx': jsx('').replace('JSON_EXPR', '`${JSON.stringify(post)}`'),
    });
    expect(f?.suggestion).toMatch(
      /^- JSON\.stringify\(post\)\n\+ JSON\.stringify\(post\)\.replace/,
    );
  });

  it('patches the React.createElement form and non-ASCII sources', async () => {
    const [f] = await findingsFor('NA005', {
      'package.json': PKG,
      'c.ts':
        "const t = 'é😀';\r\nexport const e = (post) => createElement('script', { dangerouslySetInnerHTML: { __html: JSON.stringify(post) } });",
    });
    expect(f?.suggestion).toMatch(
      /^- JSON\.stringify\(post\)\n\+ JSON\.stringify\(post\)\.replace/,
    );
  });

  it('falls back to the suffix hint for very long calls', async () => {
    const long = 'x'.repeat(130);
    const [f] = await findingsFor('NA005', {
      'package.json': PKG,
      'c.tsx': jsx('').replace('JSON_EXPR', `JSON.stringify({ ${long}: post })`),
    });
    expect(f?.suggestion).toContain('Append .replace(/</g');
  });

  it('falls back to a generic hint without source offsets', () => {
    const text = suggestJsonEscape(
      { rel: 'x.tsx', code: '', ast: {} as never },
      { type: 'CallExpression', loc: { start: { line: 3 } } } as never,
      3,
    );
    expect(text).toContain('Append .replace(/</g');
  });
});

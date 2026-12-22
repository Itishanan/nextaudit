import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';
import { afterAll, describe, expect, it } from 'vitest';
// @ts-expect-error plain ESM script without type declarations
import { escapeCell, renderSummary } from '../scripts/action-summary.mjs';
import { fixture } from './helpers.js';

const root = fileURLToPath(new URL('..', import.meta.url));
interface Step {
  id?: string;
  uses?: string;
  'continue-on-error'?: string;
  run?: string;
  shell?: string;
  if?: string;
  with?: Record<string, string>;
}

const action = parse(readFileSync(join(root, 'action.yml'), 'utf8')) as {
  inputs: Record<string, { default?: string; required?: boolean; description: string }>;
  outputs: Record<string, { value: string }>;
  runs: { using: string; steps: Step[] };
};

describe('action.yml', () => {
  it('is a composite action with the documented inputs and defaults', () => {
    expect(action.runs.using).toBe('composite');
    expect(Object.keys(action.inputs).sort()).toEqual([
      'config',
      'fail-on',
      'path',
      'upload-sarif',
    ]);
    expect(action.inputs.path?.default).toBe('.');
    expect(action.inputs['upload-sarif']?.default).toBe('true');
    expect(action.inputs['fail-on']?.default).toBe('');
    for (const input of Object.values(action.inputs)) expect(input.description).toBeTruthy();
  });

  it('never interpolates inputs into a shell script (script injection)', () => {
    for (const step of action.runs.steps) {
      if (typeof step.run === 'string') expect(step.run).not.toMatch(/\$\{\{/);
    }
  });

  it('gives every run step a shell, and pins third-party actions to a major version', () => {
    for (const step of action.runs.steps) {
      if (step.run) expect(step.shell).toBe('bash');
      if (step.uses) expect(step.uses).toMatch(/^[\w.-]+\/[\w./-]+@v\d+$/);
    }
  });

  it('uploads the scan SARIF under the nextaudit category and gates last', () => {
    const steps = action.runs.steps;
    const upload = steps.find((s) =>
      String(s.uses).startsWith('github/codeql-action/upload-sarif'),
    );
    expect(upload?.with?.category).toBe('nextaudit');
    expect(upload?.if).toContain("inputs.upload-sarif != 'false'");
    expect(upload?.if).toContain('!cancelled()');
    expect(upload?.if).not.toContain('always()');
    // fork / Dependabot PRs have a read-only token: a failed upload must not fail the job
    expect(upload?.['continue-on-error']).toContain('head.repo.fork');
    expect(upload?.['continue-on-error']).toContain('dependabot[bot]');
    expect(steps.at(-1)?.if).toContain("gate-failed == 'true'");
    // a status function is required, otherwise a failed upload would skip the gate step
    expect(steps.at(-1)?.if).toContain('!cancelled()');
    expect(steps.indexOf(upload as Step)).toBeLessThan(steps.length - 1);
  });

  it('exposes outputs that exist on the scan step', () => {
    const scan = action.runs.steps.find((s) => s.id === 'scan');
    expect(scan).toBeDefined();
    for (const out of Object.values(action.outputs))
      expect(out.value).toContain('steps.scan.outputs.');
  });
});

const sample = {
  summary: { total: 2, critical: 0, high: 1, medium: 0, low: 1, suppressed: 1, filesScanned: 7 },
  findings: [
    {
      ruleId: 'NA005',
      ruleName: 'dangerous-html',
      severity: 'low',
      message: 'a | pipe <script> and\nnewline',
      file: 'app/page.tsx',
      line: 3,
      docsUrl: 'https://example.test/NA005',
    },
    {
      ruleId: 'NA001',
      ruleName: 'server-action-no-auth',
      severity: 'high',
      message: 'unauthenticated',
      file: 'app/actions.ts',
      line: 9,
      docsUrl: 'https://example.test/NA001',
    },
  ],
};

describe('renderSummary', () => {
  it('renders a severity-sorted table with escaped cells', () => {
    const md: string = renderSummary(sample);
    expect(md).toContain('**2 finding(s)** in 7 scanned file(s)');
    expect(md).toContain('🔴 1 high');
    expect(md).toContain('1 suppressed');
    expect(md.indexOf('NA001')).toBeLessThan(md.indexOf('NA005'));
    expect(md).toContain('a \\| pipe &lt;script&gt; and newline');
    expect(md).toContain('`app/actions.ts:9`');
    expect(md).not.toContain('Failing the job');
  });

  it('announces a failed gate', () => {
    expect(renderSummary(sample, { failOn: 'high', gateFailed: true })).toContain(
      'Failing the job: at least one finding is at or above `high`',
    );
  });

  it('renders the clean state', () => {
    const md: string = renderSummary({
      summary: { total: 0, filesScanned: 4, suppressed: 0 },
      findings: [],
    });
    expect(md).toContain('✅ No findings in 4 scanned file(s).');
    expect(md).not.toContain('| Severity');
  });

  it('caps the table at 50 rows', () => {
    const findings = Array.from({ length: 60 }, (_, i) => ({ ...sample.findings[1], line: i + 1 }));
    const md: string = renderSummary({ summary: { ...sample.summary, total: 60 }, findings });
    expect(md.match(/^\| 🔴/gm)).toHaveLength(50);
    expect(md).toContain('…and 10 more');
  });

  it('escapes markdown-significant characters', () => {
    expect(escapeCell('a|b`c<d>\\&')).toBe("a\\|b'c&lt;d&gt;\\\\&amp;");
    expect(escapeCell('![x](https://evil.test/p.png) @octocat #12')).toBe(
      '\\!\\[x\\]\\(https://evil.test/p.png\\) @\u200boctocat #\u200b12',
    );
  });
});

describe('scripts/action-run.mjs (needs a build: npm run build)', () => {
  const built = existsSync(join(root, 'dist/cli.js'));
  const tmp = mkdtempSync(join(tmpdir(), 'nextaudit-action-'));
  afterAll(() => rmSync(tmp, { recursive: true, force: true }));

  function run(inputs: Record<string, string>) {
    const out = join(tmp, `out-${Math.random().toString(36).slice(2)}`);
    const summary = `${out}.summary`;
    writeFileSync(out, '');
    writeFileSync(summary, '');
    const result = spawnSync(process.execPath, [join(root, 'scripts/action-run.mjs')], {
      encoding: 'utf8',
      env: {
        PATH: process.env.PATH,
        RUNNER_TEMP: tmp,
        GITHUB_OUTPUT: out,
        GITHUB_STEP_SUMMARY: summary,
        ...inputs,
      },
    });
    const outputs = Object.fromEntries(
      readFileSync(out, 'utf8')
        .trim()
        .split('\n')
        .filter(Boolean)
        .map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]),
    );
    return { result, outputs, summary: readFileSync(summary, 'utf8') };
  }

  it.runIf(built)(
    'fails the gate on the vulnerable fixture but still writes SARIF + summary',
    () => {
      const { result, outputs, summary } = run({
        INPUT_PATH: fixture('vulnerable-app'),
        INPUT_FAIL_ON: 'high',
      });
      expect(result.status).toBe(0);
      expect(outputs['gate-failed']).toBe('true');
      expect(Number(outputs.findings)).toBeGreaterThan(0);
      const sarif = JSON.parse(readFileSync(outputs['sarif-file'] as string, 'utf8'));
      expect(sarif.version).toBe('2.1.0');
      expect(sarif.runs[0].results.length).toBeGreaterThan(0);
      expect(summary).toContain('## nextaudit results');
      expect(result.stdout).not.toMatch(/^::/m);
      expect(summary).toContain('Failing the job');
    },
  );

  it.runIf(built)('passes with fail-on none', () => {
    const { outputs } = run({ INPUT_PATH: fixture('vulnerable-app'), INPUT_FAIL_ON: 'none' });
    expect(outputs['gate-failed']).toBe('false');
  });

  it.runIf(built)('passes on the clean fixture', () => {
    const { outputs, summary } = run({ INPUT_PATH: fixture('clean-app') });
    expect(outputs['gate-failed']).toBe('false');
    expect(outputs.findings).toBe('0');
    expect(summary).toContain('No findings');
  });

  it.runIf(built)('treats a path that looks like a flag as a path, not an option', () => {
    const { result, outputs } = run({ INPUT_PATH: '--help' });
    expect(result.status).toBe(2);
    expect(outputs['gate-failed']).toBeUndefined();
    expect(result.stderr).toContain('is not a directory');
  });

  it.runIf(built)('uses a separate output directory per invocation', () => {
    const a = run({ INPUT_PATH: fixture('clean-app') });
    const b = run({ INPUT_PATH: fixture('clean-app') });
    expect(a.outputs['sarif-file']).not.toBe(b.outputs['sarif-file']);
    expect(existsSync(a.outputs['sarif-file'] as string)).toBe(true);
  });

  it.runIf(built)('honours the config input', () => {
    const cfg = join(tmp, 'strict.json');
    writeFileSync(cfg, JSON.stringify({ failOn: 'none' }));
    const { outputs } = run({ INPUT_PATH: fixture('vulnerable-app'), INPUT_CONFIG: cfg });
    expect(outputs['gate-failed']).toBe('false');
    expect(Number(outputs.findings)).toBeGreaterThan(0);
  });

  it.runIf(built)('exits 2 for an invalid fail-on value', () => {
    const { result, outputs } = run({ INPUT_PATH: fixture('clean-app'), INPUT_FAIL_ON: 'bogus' });
    expect(result.status).toBe(2);
    expect(outputs['gate-failed']).toBeUndefined();
  });
});

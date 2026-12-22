// Entry point of the composite GitHub Action (see ../action.yml).
// Inputs arrive as environment variables (never interpolated into shell), so untrusted
// values such as the `path` input cannot inject commands.
import { spawnSync } from 'node:child_process';
import { appendFileSync, existsSync, mkdtempSync, readFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderSummary } from './action-summary.mjs';

const cli = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
const env = process.env;
// A fresh directory per invocation: several action steps in one job must not clobber each other.
const dir = mkdtempSync(join(env.RUNNER_TEMP || tmpdir(), 'nextaudit-'));
const sarifFile = join(dir, 'nextaudit.sarif');
const jsonFile = join(dir, 'nextaudit.json');

const target = env.INPUT_PATH || '.';
const failOn = (env.INPUT_FAIL_ON || '').trim();
const config = (env.INPUT_CONFIG || '').trim();
const flags = [...(config ? ['--config', config] : []), '--no-color'];

function fail(message) {
  process.stderr.write(`::error::${message}\n`);
  process.exit(2);
}

if (!existsSync(target) || !statSync(target).isDirectory()) {
  fail(`nextaudit: path "${target.replace(/[\r\n]/g, ' ')}" is not a directory`);
}

function setOutput(name, value) {
  if (env.GITHUB_OUTPUT) appendFileSync(env.GITHUB_OUTPUT, `${name}=${value}\n`);
}

/** Make sure text from the scanned repo can't start a workflow command (`::error::`, `::stop-commands::`...). */
function defang(text) {
  return text.replace(/^(\s*)::/gm, '$1\u200b::');
}

function scan(args) {
  // `--` keeps a path such as `--help` from being parsed as a flag.
  const result = spawnSync(process.execPath, [cli, ...flags, ...args, '--', target], {
    encoding: 'utf8',
  });
  if (result.stdout) process.stdout.write(defang(result.stdout));
  if (result.stderr) process.stderr.write(defang(result.stderr));
  if (result.error || result.signal) {
    fail(`nextaudit could not run: ${result.error?.message ?? `killed by ${result.signal}`}`);
  }
  return result.status ?? 2;
}

// 1. SARIF for code scanning: never gate here, the gate is applied by the JSON run below.
if (scan(['--sarif', '-o', sarifFile, '--fail-on', 'none']) !== 0 || !existsSync(sarifFile)) {
  fail('nextaudit failed to produce the SARIF report (see log above)');
}
setOutput('sarif-file', sarifFile);

// 2. JSON for the job summary, with the real --fail-on gate (or the config's failOn).
const code = scan(['--json', '-o', jsonFile, ...(failOn ? ['--fail-on', failOn] : [])]);
if ((code !== 0 && code !== 1) || !existsSync(jsonFile)) fail('nextaudit failed (see log above)');
let report;
try {
  report = JSON.parse(readFileSync(jsonFile, 'utf8'));
} catch {
  fail('nextaudit produced an unreadable JSON report');
}
const gateFailed = code === 1;

if (env.GITHUB_STEP_SUMMARY) {
  appendFileSync(
    env.GITHUB_STEP_SUMMARY,
    `${renderSummary(report, { failOn: failOn || undefined, gateFailed })}\n`,
  );
}
setOutput('findings', report.summary.total);
setOutput('gate-failed', gateFailed ? 'true' : 'false');
process.stdout.write(
  `nextaudit: ${report.summary.total} finding(s), gate ${gateFailed ? 'FAILED' : 'passed'}\n`,
);

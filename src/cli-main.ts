import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  BASELINE_FILENAME,
  BaselineError,
  applyBaseline,
  createBaseline,
  formatBaseline,
  readBaseline,
} from './baseline.js';
import { ChangedSinceError, changedFilesSince, filterChanged } from './changed.js';
import { parseArgs } from 'node:util';
import { audit, shouldFail } from './audit.js';
import { ConfigError } from './config.js';
import { formatJson } from './reporters/json.js';
import { formatMarkdown } from './reporters/markdown.js';
import { createColors, formatPretty } from './reporters/pretty.js';
import { formatSarif } from './reporters/sarif.js';
import { rules } from './rules/index.js';
import { SEVERITIES, type Severity } from './types.js';
import { HOMEPAGE, VERSION } from './version.js';

const HELP = `nextaudit ${VERSION} — static security audit for Next.js apps

Usage
  $ nextaudit [path] [options]

Options
  --format <name>        Report format: pretty (default) | json | sarif | markdown
  --json                 Shorthand for --format json
  --sarif                Shorthand for --format sarif (GitHub code scanning)
  -o, --output <file>    Write the report to a file instead of stdout
  --fail-on <severity>   Exit 1 when a finding is at least this severe:
                         critical | high | medium | low | none   (default: high)
  --baseline <file>      Hide findings recorded in a baseline file; report only new ones
  --changed-since <ref>  Report only findings in files changed since a git ref (merge-base with HEAD,
                         plus uncommitted and untracked files), e.g. origin/main
  --fix                  Print ready-to-paste patches for findings that have one (NA002, NA004, NA005).
                         Never modifies your files
  --baseline-write       Record the current findings in a baseline file and exit 0
  --baseline-file <file> Baseline path (default: nextaudit-baseline.json in the scanned path; relative paths resolve from the cwd)
  -c, --config <file>    Config file (default: ./nextaudit.config.json if present)
  --no-color             Disable colors (also honours NO_COLOR)
  --list-rules           List available rules and exit
  -v, --version          Print the version
  -h, --help             Show this help

Exit codes
  0  no findings at or above --fail-on
  1  findings at or above --fail-on
  2  usage or configuration error

Examples
  $ npx nextaudit
  $ npx nextaudit apps/web --fail-on medium
  $ npx nextaudit --sarif -o nextaudit.sarif
  $ npx nextaudit --format markdown -o nextaudit.md
  $ npx nextaudit --changed-since origin/main
  $ npx nextaudit --fix
  $ npx nextaudit --baseline-write
  $ npx nextaudit --baseline nextaudit-baseline.json

Docs: ${HOMEPAGE}
`;

function listRules(color: boolean): string {
  const c = createColors(color);
  const lines = rules.map(
    (r) => `  ${c.cyan(r.id)}  ${r.name.padEnd(28)} ${r.severity.padEnd(9)} ${c.dim(r.title)}`,
  );
  return `${lines.join('\n')}\n`;
}

export async function main(argv: string[] = process.argv.slice(2)): Promise<number> {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        format: { type: 'string' },
        json: { type: 'boolean' },
        sarif: { type: 'boolean' },
        output: { type: 'string', short: 'o' },
        'fail-on': { type: 'string' },
        baseline: { type: 'string' },
        'changed-since': { type: 'string' },
        fix: { type: 'boolean' },
        'baseline-write': { type: 'boolean' },
        'baseline-file': { type: 'string' },
        config: { type: 'string', short: 'c' },
        color: { type: 'boolean' },
        'no-color': { type: 'boolean' },
        'list-rules': { type: 'boolean' },
        version: { type: 'boolean', short: 'v' },
        help: { type: 'boolean', short: 'h' },
      },
    });
  } catch (error) {
    process.stderr.write(`nextaudit: ${(error as Error).message}\n\n${HELP}`);
    return 2;
  }
  const { values, positionals } = parsed;
  const color =
    !values['no-color'] &&
    values.color !== false &&
    !process.env.NO_COLOR &&
    (values.color === true || Boolean(process.stdout.isTTY));

  if (values.help) {
    process.stdout.write(HELP);
    return 0;
  }
  if (values.version) {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }
  if (values['list-rules']) {
    process.stdout.write(listRules(color));
    return 0;
  }
  const FORMATS = ['pretty', 'json', 'sarif', 'markdown'] as const;
  type Format = (typeof FORMATS)[number];
  if (values.format !== undefined && !(FORMATS as readonly string[]).includes(values.format)) {
    process.stderr.write(`nextaudit: --format must be one of ${FORMATS.join(', ')}\n`);
    return 2;
  }
  const requested = new Set<Format>();
  if (values.json) requested.add('json');
  if (values.sarif) requested.add('sarif');
  if (values.format !== undefined && values.format !== 'pretty')
    requested.add(values.format as Format);
  if (requested.size > 1) {
    process.stderr.write('nextaudit: --json, --sarif and --format are mutually exclusive\n');
    return 2;
  }
  const format: Format = [...requested][0] ?? 'pretty';
  if (values.format === 'pretty' && requested.size > 0) {
    process.stderr.write('nextaudit: --format pretty conflicts with --json/--sarif\n');
    return 2;
  }
  if (values['baseline-write'] && (format !== 'pretty' || values.output)) {
    process.stderr.write(
      'nextaudit: --baseline-write cannot be combined with --json, --sarif, --format or -o\n',
    );
    return 2;
  }
  if (values.fix && (format === 'sarif' || values['baseline-write'])) {
    process.stderr.write(
      'nextaudit: --fix works with the pretty, json and markdown formats, and not with --baseline-write\n',
    );
    return 2;
  }
  if (values['changed-since'] === '') {
    process.stderr.write('nextaudit: --changed-since requires a git ref\n');
    return 2;
  }
  if (values['changed-since'] !== undefined && values['baseline-write']) {
    process.stderr.write('nextaudit: --changed-since cannot be combined with --baseline-write\n');
    return 2;
  }
  if (values.baseline === '') {
    process.stderr.write('nextaudit: --baseline requires a non-empty path\n');
    return 2;
  }
  if (values.baseline !== undefined && values['baseline-write']) {
    process.stderr.write('nextaudit: --baseline cannot be combined with --baseline-write\n');
    return 2;
  }
  if (values['baseline-file'] === '') {
    process.stderr.write('nextaudit: --baseline-file requires a non-empty path\n');
    return 2;
  }
  if (values['baseline-file'] !== undefined && values.baseline !== undefined) {
    process.stderr.write(
      'nextaudit: --baseline-file is for --baseline-write; pass the path to --baseline instead\n',
    );
    return 2;
  }
  if (values['baseline-file'] !== undefined && !values['baseline-write']) {
    process.stderr.write('nextaudit: --baseline-file requires --baseline-write\n');
    return 2;
  }
  if (positionals.length > 1) {
    process.stderr.write('nextaudit: expected at most one path\n');
    return 2;
  }
  const failOnArg = values['fail-on'];
  if (
    failOnArg !== undefined &&
    failOnArg !== 'none' &&
    !(SEVERITIES as readonly string[]).includes(failOnArg)
  ) {
    process.stderr.write(
      `nextaudit: --fail-on must be one of ${[...SEVERITIES, 'none'].join(', ')}\n`,
    );
    return 2;
  }

  const root = positionals[0] ?? '.';
  try {
    const baseline = values.baseline === undefined ? null : readBaseline(resolve(values.baseline));
    const changed =
      values['changed-since'] === undefined
        ? null
        : changedFilesSince(resolve(root), values['changed-since']);
    let result = await audit(root, values.config ? { configPath: values.config } : {});
    if (values['baseline-write']) {
      const target = values['baseline-file']
        ? resolve(values['baseline-file'])
        : resolve(result.root, BASELINE_FILENAME);
      try {
        writeFileSync(target, formatBaseline(createBaseline(result.root, result.findings)));
      } catch (error) {
        process.stderr.write(`nextaudit: cannot write baseline: ${(error as Error).message}\n`);
        return 2;
      }
      process.stderr.write(
        `nextaudit: baseline with ${result.findings.length} finding(s) written to ${target}\n`,
      );
      return 0;
    }
    if (baseline) {
      const applied = applyBaseline(result.root, result.findings, baseline);
      result = { ...result, findings: applied.findings, baselined: applied.baselined };
      process.stderr.write(
        `nextaudit: ${applied.baselined} known finding(s) hidden by baseline` +
          (applied.stale > 0
            ? `; ${applied.stale} baseline entr${applied.stale === 1 ? 'y' : 'ies'} no longer match (fixed or changed — refresh with --baseline-write)`
            : '') +
          (applied.baselined === 0 && applied.stale > 0
            ? ' (nothing matched: was the baseline written from a different scanned path?)'
            : '') +
          '\n',
      );
    }
    if (changed) {
      const before = result.findings.length;
      result = { ...result, findings: filterChanged(result.findings, changed) };
      process.stderr.write(
        `nextaudit: --changed-since ${values['changed-since']}: ${changed.size} changed file(s); ` +
          `${before - result.findings.length} finding(s) in unchanged files hidden\n`,
      );
    }
    if (!values.fix) {
      result = {
        ...result,
        findings: result.findings.map(({ suggestion: _unused, ...rest }) => rest),
      };
    }
    let report: string;
    if (format === 'sarif') report = formatSarif(result, rules);
    else if (format === 'json') report = formatJson(result);
    else if (format === 'markdown') report = formatMarkdown(result, rules);
    else report = formatPretty(result, { color: color && !values.output, rules });

    if (values.output) {
      writeFileSync(values.output, report);
      process.stderr.write(
        `nextaudit: ${result.findings.length} finding(s) written to ${values.output}\n`,
      );
    } else {
      process.stdout.write(report);
    }

    const failOn = (failOnArg as Severity | 'none' | undefined) ?? result.failOn;
    return shouldFail(result.findings, failOn) ? 1 : 0;
  } catch (error) {
    if (
      error instanceof ConfigError ||
      error instanceof BaselineError ||
      error instanceof ChangedSinceError
    ) {
      process.stderr.write(`nextaudit: ${error.message}\n`);
      return 2;
    }
    throw error;
  }
}

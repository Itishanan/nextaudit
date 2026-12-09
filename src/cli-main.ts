import { writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { audit, shouldFail } from './audit.js';
import { ConfigError } from './config.js';
import { formatJson } from './reporters/json.js';
import { createColors, formatPretty } from './reporters/pretty.js';
import { formatSarif } from './reporters/sarif.js';
import { rules } from './rules/index.js';
import { SEVERITIES, type Severity } from './types.js';
import { HOMEPAGE, VERSION } from './version.js';

const HELP = `nextaudit ${VERSION} — static security audit for Next.js apps

Usage
  $ nextaudit [path] [options]

Options
  --json                 Print findings as JSON
  --sarif                Print findings as SARIF 2.1.0 (GitHub code scanning)
  -o, --output <file>    Write the report to a file instead of stdout
  --fail-on <severity>   Exit 1 when a finding is at least this severe:
                         critical | high | medium | low | none   (default: high)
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
        json: { type: 'boolean' },
        sarif: { type: 'boolean' },
        output: { type: 'string', short: 'o' },
        'fail-on': { type: 'string' },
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
  if (values.json && values.sarif) {
    process.stderr.write('nextaudit: --json and --sarif are mutually exclusive\n');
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
    const result = await audit(root, values.config ? { configPath: values.config } : {});
    let report: string;
    if (values.sarif) report = formatSarif(result, rules);
    else if (values.json) report = formatJson(result);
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
    if (error instanceof ConfigError) {
      process.stderr.write(`nextaudit: ${error.message}\n`);
      return 2;
    }
    throw error;
  }
}

#!/usr/bin/env node
import { main } from './cli-main.js';
import { HOMEPAGE } from './version.js';

main().then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    process.stderr.write(
      `nextaudit: unexpected error: ${(error as Error)?.stack ?? String(error)}\n` +
        `Please report this at ${HOMEPAGE}/issues\n`,
    );
    process.exitCode = 2;
  },
);

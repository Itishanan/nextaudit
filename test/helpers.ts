import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll } from 'vitest';
import { audit } from '../src/audit.js';
import type { Finding, NextAuditConfig } from '../src/types.js';

const created: string[] = [];

afterAll(() => {
  for (const dir of created) rmSync(dir, { recursive: true, force: true });
});

/** Write an in-memory project to a temp directory and return its path. */
export function makeProject(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'nextaudit-'));
  created.push(root);
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(root, rel);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }
  return root;
}

/** Audit an in-memory project and return findings for a single rule. */
export async function findingsFor(
  ruleId: string,
  files: Record<string, string>,
  config: Partial<NextAuditConfig> = {},
): Promise<Finding[]> {
  const root = makeProject(files);
  const result = await audit(root, { config });
  return result.findings.filter((f) => f.ruleId === ruleId);
}

export const fixture = (name: string): string =>
  fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));

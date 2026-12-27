import { calleeName, isCall, lineOf, columnOf, keyName, walk, type Node } from '../ast.js';
import type { ProjectContext } from '../project.js';
import type { RawFinding, Rule } from '../types.js';

interface HeaderRequirement {
  /** Display name. */
  name: string;
  /** Header to suggest when this requirement is missing. */
  suggest: { key: string; value: string; comment?: string };
  /** Satisfied when any of these strings appears (case-insensitive) in the config sources. */
  anyOf: (strings: Set<string>, joined: string) => boolean;
}

const has = (header: string) => (strings: Set<string>) => strings.has(header);

export const REQUIRED_HEADERS: HeaderRequirement[] = [
  {
    name: 'Content-Security-Policy',
    suggest: {
      key: 'Content-Security-Policy',
      value:
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
      comment:
        "CSP baseline that Next.js works with without nonces (inline scripts allowed): add your third-party origins, try it as Content-Security-Policy-Report-Only first, and move to a nonce-based policy to drop 'unsafe-inline'",
    },
    anyOf: has('content-security-policy'),
  },
  {
    name: 'X-Frame-Options (or CSP frame-ancestors)',
    suggest: { key: 'X-Frame-Options', value: 'DENY' },
    anyOf: (strings, joined) =>
      strings.has('x-frame-options') || joined.includes('frame-ancestors'),
  },
  {
    name: 'Strict-Transport-Security',
    suggest: { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains' },
    anyOf: has('strict-transport-security'),
  },
  {
    name: 'X-Content-Type-Options',
    suggest: { key: 'X-Content-Type-Options', value: 'nosniff' },
    anyOf: has('x-content-type-options'),
  },
  {
    name: 'Referrer-Policy',
    suggest: { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
    anyOf: has('referrer-policy'),
  },
];

/** Packages that set a full suite of security headers. */
const HEADER_PACKAGES =
  /^(next-secure-headers|@next-safe\/middleware|next-safe|@nosecone\/next|nosecone|helmet)$/;

interface Sources {
  strings: Set<string>;
  joined: string;
  usesHeaderPackage: boolean;
}

function collect(ctx: ProjectContext, files: string[]): Sources {
  const strings = new Set<string>();
  const parts: string[] = [];
  let usesHeaderPackage = false;
  const visited = new Set<string>();

  const visit = (rel: string, depth: number): void => {
    if (visited.has(rel)) return;
    visited.add(rel);
    if (rel.endsWith('.json')) {
      const text = ctx.readText(rel);
      if (!text) return;
      for (const match of text.matchAll(/"([^"\\]*(?:\\.[^"\\]*)*)"/g)) {
        const value = (match[1] ?? '').toLowerCase();
        strings.add(value);
        parts.push(value);
      }
      return;
    }
    const file = ctx.parse(rel);
    if (!file) return;
    walk(file.ast.program, (node) => {
      if (node.type === 'StringLiteral') {
        strings.add(node.value.toLowerCase());
        parts.push(node.value.toLowerCase());
      } else if (node.type === 'TemplateLiteral') {
        const text = node.quasis
          .map((q) => q.value.cooked ?? q.value.raw)
          .join(' ')
          .toLowerCase();
        strings.add(text.trim());
        parts.push(text);
      }
      let source: string | null = null;
      if (node.type === 'ImportDeclaration') source = node.source.value;
      if (
        isCall(node) &&
        calleeName(node) === 'require' &&
        node.arguments[0]?.type === 'StringLiteral'
      ) {
        source = node.arguments[0].value;
      }
      if (source) {
        if (HEADER_PACKAGES.test(source)) usesHeaderPackage = true;
        if (depth < 2) {
          const target = ctx.resolveImport(rel, source);
          if (target) visit(target, depth + 1);
        }
      }
    });
  };
  for (const f of files) visit(f, 0);
  return { strings, joined: parts.join('\n'), usesHeaderPackage };
}

/** Single-quoted JS string, or double-quoted when the text itself contains single quotes. */
function quote(text: string): string {
  return text.includes("'") ? JSON.stringify(text) : `'${text}'`;
}

/** Header entries for the missing requirements, as source lines at the given indent. */
function headerEntries(missing: HeaderRequirement[], indent: string): string[] {
  const lines: string[] = [];
  for (const { suggest } of missing) {
    if (suggest.comment) lines.push(`${indent}// ${suggest.comment}`);
    lines.push(`${indent}{ key: '${suggest.key}', value: ${quote(suggest.value)} },`);
  }
  return lines;
}

/**
 * Ready-to-paste fix. With an existing `headers()` only the missing entries are shown; otherwise a
 * complete `next.config.mjs` (or a `headers()` method for an existing config).
 */
export function suggestHeaders(
  missing: HeaderRequirement[],
  mode: 'add-entries' | 'add-method' | 'new-file',
): string {
  if (mode === 'add-entries') {
    return [
      "// Add to the headers array returned for source '/(.*)' in headers():",
      ...headerEntries(missing, ''),
    ].join('\n');
  }
  const method = [
    '  async headers() {',
    '    return [',
    '      {',
    "        source: '/(.*)',",
    '        headers: [',
    ...headerEntries(missing, '          '),
    '        ],',
    '      },',
    '    ];',
    '  },',
  ];
  if (mode === 'add-method') {
    return [
      '// Add to the config object you export from next.config (if it already has a headers key, merge into it):',
      ...method,
    ].join('\n');
  }
  return [
    "/** @type {import('next').NextConfig} */",
    'const nextConfig = {',
    ...method,
    '};',
    '',
    'export default nextConfig;',
  ].join('\n');
}

/** The `headers` key of the exported config object, for a precise report location. */
function headersNode(root: Node): Node | null {
  let found: Node | null = null;
  walk(root, (node) => {
    if (found) return false;
    if (
      (node.type === 'ObjectMethod' || node.type === 'ObjectProperty') &&
      keyName(node.key, node.computed) === 'headers'
    ) {
      found = node;
      return false;
    }
    return undefined;
  });
  return found;
}

export const missingSecurityHeaders: Rule = {
  id: 'NA004',
  name: 'missing-security-headers',
  title: 'Missing HTTP security headers',
  severity: 'medium',
  description:
    'Next.js sends no security headers by default. Without Content-Security-Policy, X-Frame-Options / frame-ancestors, Strict-Transport-Security, X-Content-Type-Options and Referrer-Policy, the app is more exposed to XSS, clickjacking, protocol downgrade, MIME sniffing and referrer leaks.',
  fix: 'Return the missing headers from `async headers()` in next.config (source: "/(.*)") or set them in middleware/proxy (required for nonce-based CSP).',
  run(ctx) {
    const isNextProject = Boolean(ctx.declaredNextRange) || ctx.nextConfigFile !== null;
    if (!isNextProject) return [];

    const configFile = ctx.nextConfigFile;
    const sources = [configFile, ctx.middlewareFile, ctx.findFirst(['vercel.json'])].filter(
      (f): f is string => f !== null,
    );
    const found = collect(ctx, sources);
    if (found.usesHeaderPackage) return [];

    const missingReqs = REQUIRED_HEADERS.filter((h) => !h.anyOf(found.strings, found.joined));
    const missing = missingReqs.map((h) => h.name);
    if (missing.length === 0) return [];

    const findings: RawFinding[] = [];
    if (configFile) {
      const parsed = ctx.parse(configFile);
      const node = parsed ? headersNode(parsed.ast.program) : null;
      findings.push({
        file: configFile,
        line: node ? lineOf(node) : 1,
        column: node ? columnOf(node) : 1,
        message: node
          ? `headers() in ${configFile} does not set: ${missing.join(', ')}`
          : `${configFile} has no headers() config; missing: ${missing.join(', ')}`,
        suggestion: suggestHeaders(missingReqs, node ? 'add-entries' : 'add-method'),
      });
    } else {
      findings.push({
        file: 'package.json',
        line: ctx.lineContaining('package.json', /"next"\s*:/),
        column: 1,
        message: `No next.config.* found, so no security headers are configured; missing: ${missing.join(', ')}`,
        fix: 'Create next.config.mjs with an `async headers()` function that returns the missing headers for source "/(.*)".',
        suggestion: suggestHeaders(missingReqs, 'new-file'),
      });
    }
    return findings;
  },
};

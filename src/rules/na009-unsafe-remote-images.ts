import {
  columnOf,
  keyName,
  lineOf,
  stringValue,
  topLevelBindings,
  unwrap,
  walk,
  type Node,
} from '../ast.js';
import type { RawFinding, Rule } from '../types.js';

/** Suffixes shared by many unrelated owners: `**.<suffix>` is as open as `**` for an attacker. */
const SHARED_SUFFIXES = new Set([
  'co.uk',
  'org.uk',
  'ac.uk',
  'gov.uk',
  'com.au',
  'co.nz',
  'co.jp',
  'co.in',
  'com.br',
  'vercel.app',
  'netlify.app',
  'github.io',
  'pages.dev',
  'workers.dev',
  'web.app',
  'firebaseapp.com',
  'herokuapp.com',
  'amazonaws.com',
  'cloudfront.net',
  'azurewebsites.net',
  'blogspot.com',
]);

/** `**` (any host), `**.com` (bare TLD) or `**.vercel.app` (shared hosting suffix). */
function isAnyHost(value: string): boolean {
  const v = value.trim().toLowerCase();
  if (v === '**') return true;
  if (!v.startsWith('**.')) return false;
  const rest = v.slice(3);
  return /^[a-z]{2,}$/.test(rest) || SHARED_SUFFIXES.has(rest);
}

/** Max identifier hops when resolving `images: imagesConfig` style indirection. */
const MAX_HOPS = 3;

export const unsafeRemoteImages: Rule = {
  id: 'NA009',
  name: 'unsafe-remote-images',
  title: 'Image optimizer allows any remote host',
  severity: 'medium',
  description:
    'A `**` hostname in `images.remotePatterns` lets anyone point /_next/image at an arbitrary host. Attackers can burn your bandwidth and compute, serve content through your domain, and probe internal addresses. Wildcards in `images.domains` are not supported by Next.js and are reported as a likely misconfiguration.',
  fix: 'List the exact hostnames you load images from in `images.remotePatterns` (add `protocol`, `pathname` and `port` where possible).',
  run(ctx) {
    const configFile = ctx.nextConfigFile;
    if (!configFile) return [];
    const parsed = ctx.parse(configFile);
    if (!parsed) return [];

    const bindings = topLevelBindings(parsed.ast);
    const resolve = (node: Node): Node => {
      let current = unwrap(node);
      for (let hop = 0; hop < MAX_HOPS && current.type === 'Identifier'; hop++) {
        const target = bindings.get(current.name);
        if (!target) break;
        current = unwrap(target);
      }
      return current;
    };

    /** Leaf values of `a ? b : c`, `a || b` and `a ?? b`, so either branch is checked. */
    const leaves = (node: Node, depth = 0): Node[] => {
      const n = resolve(node);
      if (depth > MAX_HOPS) return [n];
      if (n.type === 'ConditionalExpression') {
        return [...leaves(n.consequent, depth + 1), ...leaves(n.alternate, depth + 1)];
      }
      if (n.type === 'LogicalExpression') {
        return [...leaves(n.left, depth + 1), ...leaves(n.right, depth + 1)];
      }
      return [n];
    };

    /** Elements of an array, following spreads of local arrays. */
    const elementsOf = (node: Node, depth = 0): Node[] => {
      const out: Node[] = [];
      for (const leaf of leaves(node)) {
        if (leaf.type !== 'ArrayExpression') continue;
        for (const el of leaf.elements) {
          if (!el) continue;
          if (el.type === 'SpreadElement') {
            if (depth < MAX_HOPS) out.push(...elementsOf(el.argument, depth + 1));
          } else {
            out.push(el);
          }
        }
      }
      return out;
    };

    /** Properties of an object, following spreads of local objects. */
    const propertiesOf = (node: Node, depth = 0): Node[] => {
      const out: Node[] = [];
      for (const leaf of leaves(node)) {
        if (leaf.type !== 'ObjectExpression') continue;
        for (const prop of leaf.properties) {
          if (prop.type === 'SpreadElement') {
            if (depth < MAX_HOPS) out.push(...propertiesOf(prop.argument, depth + 1));
          } else {
            out.push(prop);
          }
        }
      }
      return out;
    };

    const findings: RawFinding[] = [];
    const seen = new Set<Node>();

    const report = (node: Node, value: string, key: 'hostname' | 'domains'): void => {
      if (seen.has(node)) return;
      seen.add(node);
      findings.push({
        file: configFile,
        line: lineOf(node),
        column: columnOf(node),
        message:
          key === 'hostname'
            ? `images.remotePatterns allows any host (hostname: '${value}') in ${configFile}`
            : `images.domains contains the wildcard '${value}' in ${configFile}; Next.js matches domains exactly, so this entry does not do what it looks like`,
        ...(key === 'domains'
          ? {
              severity: 'low' as const,
              fix: 'List exact hostnames in `images.domains`, or use `images.remotePatterns` (e.g. `{ hostname: "**.example.com" }`) for subdomain wildcards.',
            }
          : {}),
      });
    };

    const checkPattern = (entry: Node): void => {
      for (const obj of leaves(entry)) {
        for (const prop of propertiesOf(obj)) {
          if (prop.type !== 'ObjectProperty' || keyName(prop.key, prop.computed) !== 'hostname') {
            continue;
          }
          for (const valueNode of leaves(prop.value)) {
            const value = stringValue(valueNode);
            if (value !== null && isAnyHost(value)) report(valueNode, value.trim(), 'hostname');
          }
        }
      }
    };

    const checkImages = (images: Node): void => {
      for (const prop of propertiesOf(images)) {
        if (prop.type !== 'ObjectProperty') continue;
        const name = keyName(prop.key, prop.computed);
        if (name === 'remotePatterns') {
          for (const element of elementsOf(prop.value)) checkPattern(element);
        } else if (name === 'domains') {
          for (const element of elementsOf(prop.value)) {
            for (const el of leaves(element)) {
              const value = stringValue(el)?.trim();
              if (value && (isAnyHost(value) || value === '*')) report(el, value, 'domains');
            }
          }
        }
      }
    };

    walk(parsed.ast.program, (node, parents) => {
      if (node.type !== 'ObjectProperty' || keyName(node.key, node.computed) !== 'images') return;
      // Only the top-level `images` option counts, not e.g. `experimental.images` or app data.
      if (parents.some((p) => p.type === 'ObjectProperty')) return;
      checkImages(node.value);
    });
    return findings;
  },
};

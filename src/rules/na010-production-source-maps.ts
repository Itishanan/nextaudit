import { columnOf, keyName, lineOf, topLevelBindings, unwrap, walk, type Node } from '../ast.js';
import type { RawFinding, Rule } from '../types.js';

const OPTION = 'productionBrowserSourceMaps';

/** Max identifier hops / expression nesting followed when resolving the option's value. */
const MAX_HOPS = 3;

export const productionSourceMaps: Rule = {
  id: 'NA010',
  name: 'production-source-maps',
  title: 'Browser source maps are published in production',
  severity: 'low',
  description:
    '`productionBrowserSourceMaps: true` makes `next build` emit `.js.map` files that are served next to your client bundles. Anyone can download them and read your original, unminified client-side source, including comments, internal route names and API shapes, which makes finding other bugs much easier.',
  fix: 'Remove `productionBrowserSourceMaps` (it defaults to `false`). Upload source maps to your error tracker (Sentry, Datadog, …) during the build instead of serving them publicly.',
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

    /** Leaf values of `a ? b : c`, `a || b`, `a && b` and `a ?? b`, so any enabled branch is seen. */
    const leaves = (node: Node, depth = 0): Node[] => {
      const n = resolve(node);
      if (depth > MAX_HOPS) return [n];
      if (n.type === 'ConditionalExpression') {
        return [...leaves(n.consequent, depth + 1), ...leaves(n.alternate, depth + 1)];
      }
      if (n.type === 'LogicalExpression') {
        // For `a && b` the value is `b` whenever it is truthy; a falsy `a` can never be literal `true`.
        if (n.operator === '&&') return leaves(n.right, depth + 1);
        return [...leaves(n.left, depth + 1), ...leaves(n.right, depth + 1)];
      }
      return [n];
    };

    const findings: RawFinding[] = [];
    const seen = new Set<Node>();
    const check = (anchor: Node, value: Node): void => {
      for (const leaf of leaves(value)) {
        if (leaf.type !== 'BooleanLiteral' || !leaf.value) continue;
        if (seen.has(anchor)) return;
        seen.add(anchor);
        findings.push({
          file: configFile,
          line: lineOf(anchor),
          column: columnOf(anchor),
          message: `${OPTION} is enabled in ${configFile}; original client source will be downloadable from production`,
        });
      }
    };

    walk(parsed.ast.program, (node, parents) => {
      // `{ productionBrowserSourceMaps: true }` / shorthand `{ productionBrowserSourceMaps }`
      if (node.type === 'ObjectProperty' && keyName(node.key, node.computed) === OPTION) {
        // Only the top-level option counts, not e.g. `experimental.productionBrowserSourceMaps` or app data.
        if (parents.some((p) => p.type === 'ObjectProperty' || p.type === 'ObjectMethod')) return;
        check(node, node.value);
        return;
      }
      // `nextConfig.productionBrowserSourceMaps = true`
      if (
        node.type === 'AssignmentExpression' &&
        (node.operator === '=' || node.operator === '||=' || node.operator === '??=') &&
        node.left.type === 'MemberExpression' &&
        keyName(node.left.property, node.left.computed) === OPTION
      ) {
        check(node, node.right);
      }
    });
    return findings;
  },
};

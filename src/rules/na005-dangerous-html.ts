import {
  columnOf,
  dottedName,
  isCall,
  keyName,
  lineOf,
  stringValue,
  topLevelBindings,
  unwrap,
  walk,
  wildcardMatcher,
  type Node,
  type ParsedFile,
} from '../ast.js';
import type { RawFinding, Rule, Severity } from '../types.js';

type Verdict =
  | { safe: true }
  | { safe: false; severity: Severity; reason: string; fix?: string; jsonCall?: Node };

const SAFE: Verdict = { safe: true };

const JSON_FIX =
  "Escape `<` so the data cannot close the <script> tag: `JSON.stringify(data).replace(/</g, '\\\\u003c')`.";

/** Local `const x = ...` bindings anywhere in the file, for simple name resolution. */
function constBindings(file: ParsedFile): Map<string, Node> {
  const map = new Map<string, Node>(topLevelBindings(file.ast));
  walk(file.ast.program, (node) => {
    if (node.type === 'VariableDeclaration' && node.kind === 'const') {
      for (const d of node.declarations) {
        if (d.id.type === 'Identifier' && d.init && !map.has(d.id.name)) map.set(d.id.name, d.init);
      }
    }
  });
  return map;
}

function replacesLessThan(node: Node): boolean {
  if (!isCall(node)) return false;
  const name = dottedName(node.callee) ?? '';
  if (!/\.(replace|replaceAll)$/.test(name)) return false;
  const first = node.arguments[0];
  if (!first) return false;
  if (first.type === 'RegExpLiteral') return first.pattern.includes('<');
  return (stringValue(first) ?? '').includes('<');
}

export function classifyHtml(
  expr: Node,
  ctx: { isSanitizer: (name: string) => boolean; bindings: Map<string, Node> },
  depth = 0,
): Verdict {
  const node = unwrap(expr);
  if (depth > 5)
    return { safe: false, severity: 'high', reason: 'a value nextaudit cannot resolve' };

  if (stringValue(node) !== null) return SAFE;
  if (
    node.type === 'NullLiteral' ||
    node.type === 'NumericLiteral' ||
    node.type === 'BooleanLiteral'
  ) {
    return SAFE;
  }
  if (node.type === 'Identifier' && node.name === 'undefined') return SAFE;

  if (node.type === 'ConditionalExpression' || node.type === 'LogicalExpression') {
    const branches =
      node.type === 'ConditionalExpression'
        ? [node.consequent, node.alternate]
        : [node.left, node.right];
    for (const branch of branches) {
      const verdict = classifyHtml(branch, ctx, depth + 1);
      if (!verdict.safe) return verdict;
    }
    return SAFE;
  }

  if (node.type === 'Identifier') {
    const bound = ctx.bindings.get(node.name);
    if (bound) return classifyHtml(bound, ctx, depth + 1);
    return { safe: false, severity: 'high', reason: `\`${node.name}\` is not sanitized` };
  }

  if (isCall(node)) {
    const full = dottedName(node.callee) ?? '';
    const last = full.split('.').pop() ?? '';
    if (ctx.isSanitizer(full) || ctx.isSanitizer(last)) return SAFE;
    if (replacesLessThan(node)) return SAFE;
    if (full === 'JSON.stringify') {
      return {
        safe: false,
        severity: 'medium',
        reason: 'JSON.stringify() does not escape `</script>`',
        fix: JSON_FIX,
        jsonCall: node,
      };
    }
    // `.replace(...)` chains on something else, `marked(x)`, `t('key')`, ...
    return {
      safe: false,
      severity: 'high',
      reason: `the result of \`${full || 'a call'}()\` is not sanitized`,
    };
  }

  if (node.type === 'TemplateLiteral') {
    for (const inner of node.expressions) {
      const verdict = classifyHtml(inner, ctx, depth + 1);
      if (!verdict.safe) {
        return { ...verdict, reason: 'a template literal interpolates unsanitized values' };
      }
    }
    return SAFE;
  }

  if (node.type === 'BinaryExpression' && node.operator === '+') {
    for (const side of [node.left, node.right]) {
      const verdict = classifyHtml(side, ctx, depth + 1);
      if (!verdict.safe) return verdict;
    }
    return SAFE;
  }

  const label = dottedName(node);
  return {
    safe: false,
    severity: 'high',
    reason: label ? `\`${label}\` is not sanitized` : 'a dynamic value is not sanitized',
  };
}

const ESCAPE = ".replace(/</g, '\\\\u003c')";

/**
 * Ready-to-paste patch for an unescaped `JSON.stringify(...)` call. Shows a before/after pair for a
 * single-line call, or the suffix to append for a multi-line one. The call may sit on another line
 * than the finding (`const json = JSON.stringify(x)` above the JSX), so the line is named then.
 */
export function suggestJsonEscape(file: ParsedFile, call: Node, findingLine: number): string {
  const start = call.start;
  const end = call.end;
  const line = lineOf(call);
  const where = line === findingLine ? '' : ` (line ${line})`;
  if (typeof start !== 'number' || typeof end !== 'number') {
    return `Append ${ESCAPE} to the JSON.stringify(...) call${where}.`;
  }
  const source = file.code.slice(start, end);
  if (source.includes('\n') || source.length > 120) {
    return `Append ${ESCAPE} to the JSON.stringify(...) call${where}.`;
  }
  return `${where ? `line ${line}:\n` : ''}- ${source}\n+ ${source}${ESCAPE}`;
}

/** Find the `__html` value inside a `dangerouslySetInnerHTML` object. */
function htmlValue(value: Node): Node | 'opaque' | null {
  const node = unwrap(value);
  if (node.type !== 'ObjectExpression') return 'opaque';
  for (const prop of node.properties) {
    if (prop.type === 'ObjectProperty' && keyName(prop.key, prop.computed) === '__html')
      return prop.value;
    if (prop.type === 'SpreadElement') return 'opaque';
  }
  return null;
}

export const dangerousHtml: Rule = {
  id: 'NA005',
  name: 'dangerous-html',
  title: 'dangerouslySetInnerHTML with unsanitized input',
  severity: 'high',
  description:
    'dangerouslySetInnerHTML bypasses React’s escaping. Rendering a non-literal value that has not been sanitized lets attacker-controlled HTML execute scripts in your users’ browsers (stored or reflected XSS).',
  fix: 'Sanitize with DOMPurify (`isomorphic-dompurify` on the server) or sanitize-html right where the value is rendered, or render the content as text / Markdown components instead.',
  run(ctx) {
    const findings: RawFinding[] = [];
    const isSanitizer = wildcardMatcher(ctx.config.sanitizers);
    for (const rel of ctx.sourceFiles) {
      const text = ctx.readText(rel);
      if (!text?.includes('dangerouslySetInnerHTML')) continue;
      const file = ctx.parse(rel);
      if (!file) continue;
      const bindings = constBindings(file);

      const check = (valueNode: Node | null | undefined, at: Node): void => {
        if (!valueNode) return;
        const html = htmlValue(valueNode);
        if (html === null) return;
        const verdict: Verdict =
          html === 'opaque'
            ? {
                safe: false,
                severity: 'high',
                reason: `the whole \`{ __html }\` object (\`${dottedName(unwrap(valueNode)) ?? 'expression'}\`) comes from elsewhere`,
              }
            : classifyHtml(html, { isSanitizer, bindings });
        if (verdict.safe) return;
        findings.push({
          file: rel,
          line: lineOf(at),
          column: columnOf(at),
          severity: verdict.severity,
          message: `dangerouslySetInnerHTML renders HTML where ${verdict.reason}`,
          ...(verdict.fix ? { fix: verdict.fix } : {}),
          ...(verdict.jsonCall
            ? { suggestion: suggestJsonEscape(file, verdict.jsonCall, lineOf(at)) }
            : {}),
        });
      };

      walk(file.ast.program, (node) => {
        if (
          node.type === 'JSXAttribute' &&
          node.name.type === 'JSXIdentifier' &&
          node.name.name === 'dangerouslySetInnerHTML' &&
          node.value?.type === 'JSXExpressionContainer' &&
          node.value.expression.type !== 'JSXEmptyExpression'
        ) {
          check(node.value.expression, node);
        }
        // React.createElement('div', { dangerouslySetInnerHTML: { __html: x } })
        if (
          node.type === 'ObjectProperty' &&
          keyName(node.key, node.computed) === 'dangerouslySetInnerHTML'
        ) {
          check(node.value, node);
        }
      });
    }
    return findings;
  },
};

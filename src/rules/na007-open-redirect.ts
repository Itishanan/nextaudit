import {
  columnOf,
  dottedName,
  isCall,
  keyName,
  lineOf,
  stringValue,
  unwrap,
  walk,
  type Node,
  type ParsedFile,
  type t,
} from '../ast.js';
import type { RawFinding, Rule } from '../types.js';

const REDIRECT_FUNCTIONS = new Set(['redirect', 'permanentRedirect']);
/** Function parameters (or destructured keys) that carry request-controlled data. */
const SOURCE_PARAMS = new Set(['searchParams', 'params', 'formData']);
/** Members of `req` / `request` that carry request-controlled data. */
const REQUEST_NAMES = new Set(['req', 'request']);
const REQUEST_DATA_MEMBERS = new Set(['query', 'body']);
/** Hooks that return request-controlled data in client components. */
const SOURCE_HOOKS = new Set(['useSearchParams', 'useParams']);
/** Props objects whose `.params` / `.searchParams` are request-controlled. */
const PROPS_NAMES = new Set(['props', 'ctx', 'context']);
const REQUEST_DATA_METHODS = new Set(['formData', 'json', 'text']);
/** Calls that return their (tainted) argument as a string. */
const PASSTHROUGH_FUNCTIONS = new Set(['String', 'decodeURIComponent', 'decodeURI', 'use']);
/** Methods that return a (possibly) tainted string when called on a tainted receiver. */
const PASSTHROUGH_METHODS = new Set([
  'get',
  'getAll',
  'at',
  'toString',
  'trim',
  'trimStart',
  'trimEnd',
  'toLowerCase',
  'toUpperCase',
  'replace',
  'replaceAll',
  'slice',
  'substring',
]);

/** Names bound by a pattern: `a`, `{ a, b: c }`, `[a, ...rest]`, `a = 1`. */
function boundNames(pattern: Node | null | undefined, out: string[] = []): string[] {
  if (!pattern) return out;
  switch (pattern.type) {
    case 'Identifier':
      out.push(pattern.name);
      break;
    case 'AssignmentPattern':
      boundNames(pattern.left, out);
      break;
    case 'RestElement':
      boundNames(pattern.argument, out);
      break;
    case 'ArrayPattern':
      for (const el of pattern.elements) boundNames(el, out);
      break;
    case 'ObjectPattern':
      for (const prop of pattern.properties) {
        boundNames(prop.type === 'RestElement' ? prop.argument : prop.value, out);
      }
      break;
    default:
      break;
  }
  return out;
}

function isFormDataType(annotation: t.Identifier['typeAnnotation']): boolean {
  if (!annotation || annotation.type !== 'TSTypeAnnotation') return false;
  const type = annotation.typeAnnotation;
  return (
    type.type === 'TSTypeReference' &&
    type.typeName.type === 'Identifier' &&
    type.typeName.name === 'FormData'
  );
}

/** Seed taint from function parameters: `searchParams`, `params`, `formData: FormData`. */
function seedFromParam(param: Node, tainted: Set<string>): void {
  const target = param.type === 'AssignmentPattern' ? param.left : param;
  if (target.type === 'Identifier') {
    if (SOURCE_PARAMS.has(target.name) || isFormDataType(target.typeAnnotation)) {
      tainted.add(target.name);
    }
    return;
  }
  if (target.type === 'ObjectPattern') {
    for (const prop of target.properties) {
      if (prop.type !== 'ObjectProperty') continue;
      if (SOURCE_PARAMS.has(keyName(prop.key, prop.computed) ?? '')) {
        for (const name of boundNames(prop.value)) tainted.add(name);
      }
    }
  }
}

/** A string that pins the destination to this site: `/path…` (not `//`) or `https://host/…`. */
function pinsDestination(prefix: string): boolean {
  if (/^\/[^/\\]/.test(prefix)) return true;
  return /^https?:\/\/[^/?#@\\]+\//i.test(prefix);
}

class Taint {
  readonly names = new Set<string>();

  constructor(file: ParsedFile) {
    walk(file.ast.program, (node) => {
      if (
        node.type === 'FunctionDeclaration' ||
        node.type === 'FunctionExpression' ||
        node.type === 'ArrowFunctionExpression'
      ) {
        for (const param of node.params) seedFromParam(param, this.names);
      }
    });
    // Propagate through `const x = <tainted>`, destructuring and `x = <tainted>` until nothing
    // changes. Capped so pathological files cannot loop for long; chains deeper than this are rare.
    for (let changed = true, rounds = 0; changed && rounds < 10; rounds++) {
      changed = false;
      walk(file.ast.program, (node) => {
        let target: Node | null = null;
        let value: Node | null = null;
        if (node.type === 'VariableDeclarator' && node.init) {
          target = node.id;
          value = node.init;
        } else if (node.type === 'AssignmentExpression' && node.operator === '=') {
          target = node.left;
          value = node.right;
        }
        if (!target || !value || !this.isTainted(value)) return;
        for (const name of boundNames(target)) {
          if (!this.names.has(name)) {
            this.names.add(name);
            changed = true;
          }
        }
      });
    }
  }

  /** Source text of the redirect target when it is derived from request data, else `null`. */
  taintSource(expr: Node, code: string): string | null {
    const node = unwrap(expr);
    if (!this.isTainted(node)) return null;
    const text =
      node.start !== undefined && node.start !== null && node.end !== undefined && node.end !== null
        ? code.slice(node.start, node.end)
        : '';
    const oneLine = text.replace(/\s+/g, ' ').trim();
    if (!oneLine) return dottedName(node) ?? 'request data';
    return oneLine.length > 60 ? `${oneLine.slice(0, 57)}...` : oneLine;
  }

  isTainted(expr: Node, depth = 0): boolean {
    if (depth > 8) return false;
    const node = unwrap(expr);
    const next = (n: Node): boolean => this.isTainted(n, depth + 1);
    switch (node.type) {
      case 'Identifier':
        return this.names.has(node.name);
      case 'AwaitExpression':
        return next(node.argument);
      case 'MemberExpression':
      case 'OptionalMemberExpression': {
        const prop = keyName(node.property, node.computed);
        if (prop === 'searchParams') return true;
        const object = unwrap(node.object);
        if (prop === 'params' && object.type === 'Identifier' && PROPS_NAMES.has(object.name)) {
          return true;
        }
        if (
          object.type === 'Identifier' &&
          REQUEST_NAMES.has(object.name) &&
          REQUEST_DATA_MEMBERS.has(prop ?? '')
        ) {
          return true;
        }
        return next(node.object);
      }
      case 'CallExpression':
      case 'OptionalCallExpression': {
        const callee = unwrap(node.callee);
        if (callee.type === 'Identifier') {
          if (SOURCE_HOOKS.has(callee.name)) return true;
          return PASSTHROUGH_FUNCTIONS.has(callee.name) && node.arguments.some((a) => next(a));
        }
        if (callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') {
          const method = keyName(callee.property, callee.computed) ?? '';
          const object = unwrap(callee.object);
          if (
            REQUEST_DATA_METHODS.has(method) &&
            object.type === 'Identifier' &&
            REQUEST_NAMES.has(object.name)
          ) {
            return true;
          }
          return PASSTHROUGH_METHODS.has(method) && next(object);
        }
        return false;
      }
      case 'TemplateLiteral': {
        const prefix = node.quasis[0]?.value.cooked ?? '';
        if (pinsDestination(prefix)) return false;
        // `${BASE}/${x}`: the destination starts with a value that is not request data.
        const first = node.expressions[0];
        if (prefix === '' && first && !next(first)) return false;
        return node.expressions.some((e) => next(e));
      }
      case 'BinaryExpression': {
        if (node.operator !== '+') return false;
        // `+` chains are left-associative: the leftmost operand decides where the URL starts.
        let leftmost: Node = unwrap(node.left);
        while (leftmost.type === 'BinaryExpression' && leftmost.operator === '+') {
          leftmost = unwrap(leftmost.left);
        }
        const start = stringValue(leftmost);
        if (start !== null ? pinsDestination(start) : !next(leftmost)) return false;
        return next(node.left) || next(node.right);
      }
      case 'ConditionalExpression':
        return next(node.consequent) || next(node.alternate);
      case 'LogicalExpression':
        // `a && b` evaluates to `b` whenever it is not falsy, so `a` never reaches the redirect.
        return node.operator === '&&' ? next(node.right) : next(node.left) || next(node.right);
      default:
        return false;
    }
  }
}

/** Local names that refer to `redirect` / `permanentRedirect` from `next/navigation`. */
function redirectImports(file: ParsedFile): Map<string, string> {
  const locals = new Map<string, string>();
  for (const stmt of file.ast.program.body) {
    if (stmt.type !== 'ImportDeclaration' || stmt.source.value !== 'next/navigation') continue;
    for (const spec of stmt.specifiers) {
      if (spec.type !== 'ImportSpecifier') continue;
      const imported =
        spec.imported.type === 'Identifier' ? spec.imported.name : spec.imported.value;
      if (REDIRECT_FUNCTIONS.has(imported)) locals.set(spec.local.name, imported);
    }
  }
  return locals;
}

export const openRedirect: Rule = {
  id: 'NA007',
  name: 'open-redirect',
  title: 'Redirect to a user-controlled URL',
  severity: 'medium',
  description:
    'Passing a value from searchParams, route params or form data to redirect() / permanentRedirect() lets an attacker craft a link on your domain that sends victims to a malicious site (phishing, OAuth token theft).',
  fix: 'Only redirect to relative paths you control: accept the value only if it starts with a single `/` (not `//` or `/\\`), or map it through an allowlist of known destinations.',
  run(ctx) {
    const findings: RawFinding[] = [];
    for (const rel of ctx.sourceFiles) {
      const text = ctx.readText(rel);
      if (
        !text ||
        !/\b(redirect|permanentRedirect)\b/.test(text) ||
        !text.includes('next/navigation')
      ) {
        continue;
      }
      const file = ctx.parse(rel);
      if (!file) continue;
      const locals = redirectImports(file);
      if (locals.size === 0) continue;
      const taint = new Taint(file);

      walk(file.ast.program, (node) => {
        if (!isCall(node) || node.callee.type !== 'Identifier') return;
        const fn = locals.get(node.callee.name);
        const arg = node.arguments[0];
        if (!fn || !arg || arg.type === 'SpreadElement' || arg.type === 'ArgumentPlaceholder') {
          return;
        }
        const source = taint.taintSource(arg, file.code);
        if (source === null) return;
        findings.push({
          file: rel,
          line: lineOf(node),
          column: columnOf(node),
          message: `${fn}() redirects to a URL derived from request data (\`${source}\`); an attacker can send users to any site`,
        });
      });
    }
    return findings;
  },
};

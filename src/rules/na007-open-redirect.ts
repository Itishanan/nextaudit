import {
  columnOf,
  dottedName,
  isCall,
  isFunction,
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
export function boundNames(pattern: Node | null | undefined, out: string[] = []): string[] {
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
  return /^https?:\/\/[^/?#@\\]+[/?#]/i.test(prefix);
}

/** `req.url` / `request.url`. */
function isRequestUrl(expr: Node): boolean {
  const node = unwrap(expr);
  return (
    node.type === 'MemberExpression' &&
    keyName(node.property, node.computed) === 'url' &&
    unwrap(node.object).type === 'Identifier' &&
    REQUEST_NAMES.has((unwrap(node.object) as t.Identifier).name)
  );
}

export class Taint {
  readonly names = new Set<string>();
  /** Local names bound to a URL built from the incoming request. */
  readonly urlNames = new Set<string>();
  /** `const NAME = <init>` declarations, used to resolve allowlists. */
  readonly constInits = new Map<string, Node>();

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
    walk(file.ast.program, (node) => {
      if (node.type === 'VariableDeclaration' && node.kind === 'const') {
        for (const d of node.declarations) {
          if (d.id.type === 'Identifier' && d.init) this.constInits.set(d.id.name, d.init);
        }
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
        if (target?.type === 'ObjectPattern' && value) {
          const source = unwrap(value);
          if (source.type === 'Identifier' && REQUEST_NAMES.has(source.name)) {
            // `const { nextUrl } = request`
            for (const prop of target.properties) {
              if (
                prop.type === 'ObjectProperty' &&
                keyName(prop.key, prop.computed) === 'nextUrl'
              ) {
                for (const name of boundNames(prop.value)) this.urlNames.add(name);
              }
            }
          }
        }
        if (target?.type === 'Identifier' && value && this.isRequestUrlObject(value)) {
          this.urlNames.add(target.name);
        }
        if (target?.type === 'ObjectPattern' && value && this.isRequestUrlObject(value)) {
          // `const { searchParams } = new URL(request.url)` / `request.nextUrl`
          for (const prop of target.properties) {
            if (prop.type !== 'ObjectProperty') continue;
            if (keyName(prop.key, prop.computed) !== 'searchParams') continue;
            for (const name of boundNames(prop.value)) {
              if (!this.names.has(name)) {
                this.names.add(name);
                changed = true;
              }
            }
          }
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

  /** `new URL(request.url)`, `new URL(<request data>)`, `request.nextUrl` or a local bound to one. */
  isRequestUrlObject(expr: Node): boolean {
    const node = unwrap(expr);
    if (node.type === 'Identifier') return this.urlNames.has(node.name);
    if (node.type === 'NewExpression') {
      const first = node.arguments[0];
      return (
        node.callee.type === 'Identifier' &&
        node.callee.name === 'URL' &&
        !!first &&
        first.type !== 'SpreadElement' &&
        first.type !== 'ArgumentPlaceholder' &&
        (isRequestUrl(first) || this.isTainted(first))
      );
    }
    return node.type === 'MemberExpression' && keyName(node.property, node.computed) === 'nextUrl';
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
      case 'NewExpression': {
        // `new URL(target, base)`: an absolute `target` wins over `base`, so only the first
        // argument matters; `new URL('/x', req.url)` stays safe.
        const callee = unwrap(node.callee);
        const first = node.arguments[0];
        if (callee.type !== 'Identifier' || callee.name !== 'URL' || !first) return false;
        if (first.type === 'SpreadElement' || first.type === 'ArgumentPlaceholder') return false;
        return next(first);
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

// ---------------------------------------------------------------------------
// Guards: allowlist / same-origin / relative-path checks that make a redirect safe.
// ---------------------------------------------------------------------------

type Facts = Set<string>;
const SAFE_PATH_FACTS = ['slash', 'noDouble', 'noBack'];

const union = (a: Facts, b: Facts): Facts => new Set([...a, ...b]);
const intersect = (a: Facts, b: Facts): Facts => new Set([...a].filter((f) => b.has(f)));

/** Facts of the form `name:fact` that hold when `expr` evaluates truthy (`when`) or falsy. */
function guardFacts(expr: Node, when: boolean, taint: Taint, depth = 0): Facts {
  const none: Facts = new Set();
  if (depth > 6) return none;
  const node = unwrap(expr);
  const rec = (n: Node, w: boolean): Facts => guardFacts(n, w, taint, depth + 1);
  if (node.type === 'UnaryExpression' && node.operator === '!') return rec(node.argument, !when);
  if (node.type === 'LogicalExpression' && (node.operator === '&&' || node.operator === '||')) {
    const l = rec(node.left, when);
    const r = rec(node.right, when);
    // `a && b` is true only if both are; `a || b` is false only if both are.
    return (node.operator === '&&') === when ? union(l, r) : intersect(l, r);
  }
  const out: Facts = new Set();
  const add = (name: string, fact: string): void => {
    out.add(`${name}:${fact}`);
  };
  if (isCall(node)) {
    const callee = unwrap(node.callee);
    const arg = node.arguments[0];
    if (
      (callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') &&
      arg &&
      arg.type !== 'SpreadElement' &&
      arg.type !== 'ArgumentPlaceholder'
    ) {
      const method = keyName(callee.property, callee.computed);
      const receiver = unwrap(callee.object);
      const lit = stringValue(arg);
      if (receiver.type === 'Identifier' && lit !== null) {
        const name = receiver.name;
        if (method === 'startsWith') {
          if (when && lit === '/') add(name, 'slash');
          if (when && pinsDestination(lit)) add(name, 'allow');
          if (!when && lit === '//') add(name, 'noDouble');
          if (!when && lit === '/\\') add(name, 'noBack');
        } else if (method === 'includes' && !when) {
          if (lit === '\\') add(name, 'noBack');
          if (lit === '//') add(name, 'noDouble');
        }
      }
      if (method === 'test' && receiver.type === 'RegExpLiteral' && when) {
        const target = unwrap(arg);
        if (target.type === 'Identifier' && isSafePathRegex(receiver.pattern, receiver.flags)) {
          for (const fact of SAFE_PATH_FACTS) add(target.name, fact);
        }
      }
      if ((method === 'includes' || method === 'has') && when) {
        const target = unwrap(arg);
        // An allowlist the request cannot influence: `ALLOWED.includes(next)`, `new Set([...]).has(next)`.
        if (target.type === 'Identifier' && isLiteralList(receiver, taint))
          add(target.name, 'allow');
        // `ALLOWED_HOSTS.includes(url.hostname)`: the check vouches for `url` (and the value it was built from).
        if (
          target.type === 'MemberExpression' &&
          ['origin', 'host', 'hostname'].includes(
            keyName(target.property, target.computed) ?? '',
          ) &&
          unwrap(target.object).type === 'Identifier' &&
          isLiteralList(receiver, taint)
        ) {
          add((unwrap(target.object) as t.Identifier).name, 'allow');
        }
      }
    }
    return out;
  }
  if (
    node.type === 'BinaryExpression' &&
    ['===', '==', '!==', '!='].includes(node.operator) &&
    node.operator.startsWith('=') === when
  ) {
    for (const [a, b] of [
      [node.left, node.right],
      [node.right, node.left],
    ] as const) {
      const subject = unwrap(a as Node);
      const other = unwrap(b as Node);
      if (subject.type === 'Identifier' && stringValue(other) !== null) {
        // `next === '/dashboard'`
        add(subject.name, 'allow');
      } else if (
        subject.type === 'MemberExpression' &&
        ['origin', 'host', 'hostname'].includes(
          keyName(subject.property, subject.computed) ?? '',
        ) &&
        unwrap(subject.object).type === 'Identifier' &&
        isTrustedValue(other, taint)
      ) {
        // `target.origin === base.origin` / `=== SITE_URL`
        add((unwrap(subject.object) as t.Identifier).name, 'allow');
      }
    }
  }
  return out;
}

/** `/^\/(?![\/\\])/` or `/^\/[^\/\\]/`: a single leading slash not followed by `/` or `\`. */
function isSafePathRegex(pattern: string, flags: string): boolean {
  if (flags.includes('m') || !pattern.startsWith('^\\/')) return false;
  // `^\/` then either a negative lookahead or a negated class that rejects both `/` and `\`;
  // nothing after it may introduce a top-level alternative (`|^https?:`).
  const m = /^(?:\(\?!([^)]*)\)|\[\^([^\]]*)\])(.*)$/.exec(pattern.slice(3));
  if (!m || m[3]?.includes('|')) return false;
  const set = m[1] ?? m[2] ?? '';
  return set.includes('/') && set.includes('\\\\');
}

/** A string array / `new Set([...])` of literals, directly or through a `const`. */
function isLiteralList(expr: Node, taint: Taint, depth = 0): boolean {
  const node = unwrap(expr);
  if (depth > 2) return false;
  if (node.type === 'Identifier') {
    const init = taint.constInits.get(node.name);
    return !!init && isLiteralList(init, taint, depth + 1);
  }
  if (node.type === 'ArrayExpression') {
    return node.elements.length > 0 && node.elements.every((e) => !!e && stringValue(e) !== null);
  }
  if (node.type === 'NewExpression' && node.callee.type === 'Identifier') {
    const first = node.arguments[0];
    return (
      node.callee.name === 'Set' &&
      !!first &&
      first.type !== 'SpreadElement' &&
      first.type !== 'ArgumentPlaceholder' &&
      isLiteralList(first, taint, depth + 1)
    );
  }
  return false;
}

/** A value the visitor cannot control: not request data and not read from request headers. */
function isTrustedValue(expr: Node, taint: Taint): boolean {
  if (taint.isTainted(expr)) return false;
  let trusted = true;
  walk(expr, (n) => {
    if (n.type === 'Identifier' && (n.name === 'headers' || taint.names.has(n.name))) {
      trusted = false;
    }
  });
  return trusted;
}

function isSafe(facts: Facts, name: string): boolean {
  return (
    facts.has(`${name}:allow`) || SAFE_PATH_FACTS.every((fact) => facts.has(`${name}:${fact}`))
  );
}

/** Statement that always leaves the current flow: `return`, `throw`, `redirect()`, `notFound()`. */
function exits(stmt: Node): boolean {
  if (stmt.type === 'ReturnStatement' || stmt.type === 'ThrowStatement') return true;
  if (stmt.type === 'BlockStatement') return stmt.body.some((s) => exits(s));
  if (stmt.type === 'ExpressionStatement' && isCall(stmt.expression)) {
    const callee = unwrap(stmt.expression.callee);
    return (
      callee.type === 'Identifier' &&
      ['redirect', 'permanentRedirect', 'notFound'].includes(callee.name)
    );
  }
  return false;
}

/** Statement that overwrites `name` with a value that is not request data. */
function resets(stmt: Node, name: string, taint: Taint): boolean {
  const body = stmt.type === 'BlockStatement' ? stmt.body : [stmt];
  return body.some(
    (s) =>
      s.type === 'ExpressionStatement' &&
      s.expression.type === 'AssignmentExpression' &&
      s.expression.operator === '=' &&
      s.expression.left.type === 'Identifier' &&
      s.expression.left.name === name &&
      !taint.isTainted(s.expression.right),
  );
}

interface GuardRange {
  name: string;
  start: number;
  end: number;
}

/** Source ranges inside which a request-derived local is known to be safe to redirect to. */
export function guardRanges(file: ParsedFile, taint: Taint): GuardRange[] {
  const ranges: GuardRange[] = [];
  const aliases = new Map<string, string[]>();
  walk(file.ast.program, (node) => {
    // `const target = new URL(next, base)`: a check on `target` also vouches for `next`.
    if (
      node.type === 'VariableDeclarator' &&
      node.id.type === 'Identifier' &&
      node.init &&
      unwrap(node.init).type === 'NewExpression'
    ) {
      const init = unwrap(node.init) as t.NewExpression;
      const first = init.arguments[0];
      if (first && first.type === 'Identifier') aliases.set(node.id.name, [first.name]);
    }
  });
  const cover = (
    facts: Facts,
    start: number | null | undefined,
    end: number | null | undefined,
  ) => {
    if (start === null || start === undefined || end === null || end === undefined) return;
    const names = new Set([...facts].map((f) => f.slice(0, f.lastIndexOf(':'))));
    for (const name of names) {
      if (!isSafe(facts, name)) continue;
      for (const n of [name, ...(aliases.get(name) ?? [])]) ranges.push({ name: n, start, end });
    }
  };
  const rest = (stmts: readonly Node[], index: number, blockEnd: number | null | undefined) => {
    const stmt = stmts[index];
    if (stmt?.type !== 'IfStatement' || stmt.alternate) return;
    const facts = guardFacts(stmt.test, false, taint);
    if (exits(stmt.consequent)) {
      cover(facts, stmt.end, blockEnd);
    } else {
      // `if (!isSafe(next)) next = '/'`
      const names = new Set([...facts].map((f) => f.slice(0, f.lastIndexOf(':'))));
      for (const name of names) {
        if (!resets(stmt.consequent, name, taint)) continue;
        const own = new Set([...facts].filter((f) => f.startsWith(`${name}:`)));
        cover(own, stmt.end, blockEnd);
      }
    }
  };
  walk(file.ast.program, (node) => {
    if (node.type === 'BlockStatement' || node.type === 'Program') {
      node.body.forEach((_s, i) => rest(node.body, i, node.end));
    }
    if (node.type === 'IfStatement') {
      cover(guardFacts(node.test, true, taint), node.consequent.start, node.consequent.end);
      if (node.alternate) {
        cover(guardFacts(node.test, false, taint), node.alternate.start, node.alternate.end);
      }
    } else if (node.type === 'ConditionalExpression') {
      cover(guardFacts(node.test, true, taint), node.consequent.start, node.consequent.end);
      cover(guardFacts(node.test, false, taint), node.alternate.start, node.alternate.end);
    } else if (node.type === 'LogicalExpression' && node.operator === '&&') {
      cover(guardFacts(node.left, true, taint), node.right.start, node.right.end);
    } else if (node.type === 'LogicalExpression' && node.operator === '||') {
      cover(guardFacts(node.left, false, taint), node.right.start, node.right.end);
    }
  });
  // `const target = ok(next) ? next : '/'`: the new local is only as tainted as its guarded source.
  // Scoped to the enclosing function so a same-named local elsewhere is not vouched for.
  const derived = new Set<Node>();
  for (let round = 0; round < 3; round++) {
    walk(file.ast.program, (node, parents) => {
      if (node.type !== 'VariableDeclarator' || node.id.type !== 'Identifier' || !node.init) return;
      if (derived.has(node) || !taint.isTainted(node.init)) return;
      if (!isGuarded(node.init, taint, ranges)) return;
      const scope = [...parents].reverse().find((p) => isFunction(p) || p.type === 'Program');
      derived.add(node);
      ranges.push({
        name: node.id.name,
        start: node.end ?? 0,
        end: scope?.end ?? Number.MAX_SAFE_INTEGER,
      });
    });
  }
  // A later assignment inside a guarded range may store an unchecked value: drop that range.
  const assigned: { name: string; at: number }[] = [];
  walk(file.ast.program, (node) => {
    if (
      node.type === 'AssignmentExpression' &&
      node.left.type === 'Identifier' &&
      node.start !== null &&
      node.start !== undefined &&
      !(node.operator === '=' && !taint.isTainted(node.right))
    ) {
      assigned.push({ name: node.left.name, at: node.start });
    }
  });
  return ranges.filter(
    (r) => !assigned.some((a) => a.name === r.name && r.start <= a.at && a.at < r.end),
  );
}

interface Stats {
  used: number;
  unguarded: number;
}

/** Counts request-derived values in `node`, and how many of them are not guarded where used. */
function guardStats(node: Node, taint: Taint, ranges: readonly GuardRange[], out: Stats): void {
  walk(node, (n, parents) => {
    // Conditions are not values: `ok ? next : '/'` and `ok && next` only return the right side.
    if (n.type === 'ConditionalExpression') {
      guardStats(n.consequent, taint, ranges, out);
      guardStats(n.alternate, taint, ranges, out);
      return false;
    }
    if (n.type === 'LogicalExpression' && n.operator === '&&') {
      guardStats(n.right, taint, ranges, out);
      return false;
    }
    if (n.type === 'Identifier') {
      const parent = parents[parents.length - 1];
      const isPropertyName =
        parent &&
        (parent.type === 'MemberExpression' || parent.type === 'OptionalMemberExpression') &&
        parent.property === n &&
        !parent.computed;
      if (isPropertyName || !taint.names.has(n.name)) return undefined;
      out.used++;
      const at = n.start ?? -1;
      if (!ranges.some((r) => r.name === n.name && r.start <= at && at < r.end)) out.unguarded++;
      return undefined;
    }
    if (
      n.type === 'MemberExpression' ||
      n.type === 'OptionalMemberExpression' ||
      n.type === 'CallExpression' ||
      n.type === 'OptionalCallExpression'
    ) {
      // Request data that does not go through a local (`req.query.x`, `useSearchParams()`).
      if (isDirectSource(n, taint)) {
        out.used++;
        out.unguarded++;
        return false;
      }
    }
    return undefined;
  });
}

/** True when `node` is request data by itself, without relying on a tainted local. */
function isDirectSource(node: Node, taint: Taint): boolean {
  const saved = [...taint.names];
  taint.names.clear();
  try {
    return taint.isTainted(node);
  } finally {
    for (const name of saved) taint.names.add(name);
  }
}

/** True when every request-derived value in `arg` is guarded where it is used. */
export function isGuarded(arg: Node, taint: Taint, ranges: readonly GuardRange[]): boolean {
  if (ranges.length === 0) return false;
  const stats: Stats = { used: 0, unguarded: 0 };
  guardStats(arg, taint, ranges, stats);
  return stats.used > 0 && stats.unguarded === 0;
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

/** Local names bound to `NextResponse` from `next/server`. */
function nextResponseImports(file: ParsedFile): Set<string> {
  const locals = new Set<string>();
  for (const stmt of file.ast.program.body) {
    if (stmt.type !== 'ImportDeclaration' || stmt.source.value !== 'next/server') continue;
    for (const spec of stmt.specifiers) {
      if (spec.type !== 'ImportSpecifier') continue;
      const imported =
        spec.imported.type === 'Identifier' ? spec.imported.name : spec.imported.value;
      if (imported === 'NextResponse') locals.add(spec.local.name);
    }
  }
  return locals;
}

/** True when `Response` is the global (not imported or declared in this file). */
function usesGlobalResponse(file: ParsedFile): boolean {
  for (const stmt of file.ast.program.body) {
    if (
      stmt.type === 'ImportDeclaration' &&
      stmt.specifiers.some((s) => s.local.name === 'Response')
    ) {
      return false;
    }
    if (
      (stmt.type === 'ClassDeclaration' || stmt.type === 'FunctionDeclaration') &&
      stmt.id?.name === 'Response'
    ) {
      return false;
    }
    if (
      stmt.type === 'VariableDeclaration' &&
      stmt.declarations.some((d) => d.id.type === 'Identifier' && d.id.name === 'Response')
    ) {
      return false;
    }
  }
  // Also give up when a function parameter shadows it (`function f(Response) {}`).
  let shadowed = false;
  walk(file.ast.program, (node) => {
    if (shadowed) return false;
    if (
      node.type === 'FunctionDeclaration' ||
      node.type === 'FunctionExpression' ||
      node.type === 'ArrowFunctionExpression'
    ) {
      shadowed = node.params.some((p) => boundNames(p).includes('Response'));
    }
    return undefined;
  });
  return !shadowed;
}

export const openRedirect: Rule = {
  id: 'NA007',
  name: 'open-redirect',
  title: 'Redirect to a user-controlled URL',
  severity: 'medium',
  description:
    'Passing a value from searchParams, route params, form data or the request to redirect(), permanentRedirect() or NextResponse.redirect() lets an attacker craft a link on your domain that sends victims to a malicious site (phishing, OAuth token theft).',
  fix: 'Only redirect to relative paths you control: accept the value only if it starts with a single `/` (not `//` or `/\\`), or map it through an allowlist of known destinations.',
  run(ctx) {
    const findings: RawFinding[] = [];
    for (const rel of ctx.sourceFiles) {
      const text = ctx.readText(rel);
      if (
        !text ||
        !/\b(redirect|permanentRedirect)\b/.test(text) ||
        !/next\/(navigation|server)|\bResponse\b/.test(text)
      ) {
        continue;
      }
      const file = ctx.parse(rel);
      if (!file) continue;
      const locals = redirectImports(file);
      const responses = nextResponseImports(file);
      if (usesGlobalResponse(file)) responses.add('Response');
      if (locals.size === 0 && responses.size === 0) continue;
      const taint = new Taint(file);
      const ranges = guardRanges(file, taint);

      walk(file.ast.program, (node) => {
        if (!isCall(node)) return;
        const callee = unwrap(node.callee);
        let fn: string | undefined;
        if (callee.type === 'Identifier') {
          fn = locals.get(callee.name);
        } else if (
          callee.type === 'MemberExpression' &&
          callee.object.type === 'Identifier' &&
          responses.has(callee.object.name) &&
          keyName(callee.property, callee.computed) === 'redirect'
        ) {
          fn = `${callee.object.name}.redirect`;
        }
        const arg = node.arguments[0];
        if (!fn || !arg || arg.type === 'SpreadElement' || arg.type === 'ArgumentPlaceholder') {
          return;
        }
        const source = taint.taintSource(arg, file.code);
        if (source === null) return;
        if (isGuarded(arg, taint, ranges)) return;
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

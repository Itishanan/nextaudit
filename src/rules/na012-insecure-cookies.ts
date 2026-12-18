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
} from '../ast.js';
import type { RawFinding, Rule, Severity } from '../types.js';
import { boundNames } from './na007-open-redirect.js';

/** Cookie names that carry a session / credential and must not be readable by page scripts. */
const SESSION_LIKE =
  /session|sess(?![a-z])|(?:^|[^a-z])sid(?:[^a-z]|$)|token|jwt|auth(?!or)|login|credential|remember|refresh|bearer/i;
/** Cookies that are *meant* to be read by client JS (double-submit CSRF) or hold no secret. */
const NOT_SESSION_LIKE =
  /csrf|xsrf|consent|theme|locale|lang|preference|banner|analytics|cart|expire|expiry|hint|logged|authenticated/i;

const MAX_HOPS = 3;

const isSessionLike = (name: string): boolean =>
  SESSION_LIKE.test(name) && !NOT_SESSION_LIKE.test(name);

type Flag = 'httpOnly' | 'secure' | 'sameSite';
const FLAGS: readonly Flag[] = ['httpOnly', 'secure', 'sameSite'];

/** What we know about one option: absent, explicitly weak, or present (any other value). */
type OptionState = 'absent' | 'weak' | 'ok' | 'unknown';

function firstArgs(args: readonly Node[]): Node[] {
  return args.filter((a) => a.type !== 'SpreadElement' && a.type !== 'ArgumentPlaceholder');
}

interface HeadersImports {
  /** Local names bound to `next/headers`' `cookies` function. */
  fns: Set<string>;
  /** Local names of `import * as h from 'next/headers'`. */
  namespaces: Set<string>;
}

function headersImports(file: ParsedFile): HeadersImports {
  const out: HeadersImports = { fns: new Set(), namespaces: new Set() };
  for (const stmt of file.ast.program.body) {
    if (stmt.type !== 'ImportDeclaration' || stmt.source.value !== 'next/headers') continue;
    for (const spec of stmt.specifiers) {
      if (spec.type === 'ImportNamespaceSpecifier') out.namespaces.add(spec.local.name);
      if (spec.type !== 'ImportSpecifier') continue;
      const imported =
        spec.imported.type === 'Identifier' ? spec.imported.name : spec.imported.value;
      if (imported === 'cookies') out.fns.add(spec.local.name);
    }
  }
  return out;
}

function stripAwait(node: Node): Node {
  let current = unwrap(node);
  while (current.type === 'AwaitExpression') current = unwrap(current.argument);
  return current;
}

/** Result of looking an identifier up in the enclosing scopes. */
type Binding = { kind: 'value'; node: Node } | { kind: 'opaque' } | null;

/**
 * Finds what `name` is bound to at the position described by `parents`: the closest enclosing
 * block / program declaration, or a function parameter (opaque). Only declarations are
 * considered, not later reassignments.
 */
function lookup(name: string, parents: readonly Node[]): Binding {
  for (let i = parents.length - 1; i >= 0; i--) {
    const scope = parents[i];
    if (!scope) continue;
    if (
      scope.type === 'FunctionDeclaration' ||
      scope.type === 'FunctionExpression' ||
      scope.type === 'ArrowFunctionExpression'
    ) {
      if (scope.params.some((p) => boundNames(p).includes(name))) return { kind: 'opaque' };
      continue;
    }
    if (scope.type !== 'BlockStatement' && scope.type !== 'Program') continue;
    for (const raw of scope.body) {
      const stmt =
        (raw.type === 'ExportNamedDeclaration' || raw.type === 'ExportDefaultDeclaration') &&
        raw.declaration
          ? raw.declaration
          : raw;
      if (stmt.type === 'FunctionDeclaration' && stmt.id?.name === name) {
        return { kind: 'value', node: stmt };
      }
      if (stmt.type !== 'VariableDeclaration') continue;
      for (const d of stmt.declarations) {
        if (!boundNames(d.id).includes(name)) continue;
        return d.id.type === 'Identifier' && d.init
          ? { kind: 'value', node: d.init }
          : { kind: 'opaque' };
      }
    }
  }
  return null;
}

/** Resolve local `const x = <expr>` aliases a few hops, honouring shadowing. */
function resolver(parents: readonly Node[]): (node: Node) => Node {
  return (node) => {
    let current = unwrap(node);
    for (let hop = 0; hop < MAX_HOPS && current.type === 'Identifier'; hop++) {
      const found = lookup(current.name, parents);
      if (found?.kind !== 'value') break;
      current = unwrap(found.node);
    }
    return current;
  };
}

/** The object a local helper returns: `() => ({ … })` or `function () { return { … }; }`. */
function returnedObject(fn: Node, resolve: (n: Node) => Node): Node | null {
  if (
    fn.type !== 'ArrowFunctionExpression' &&
    fn.type !== 'FunctionExpression' &&
    fn.type !== 'FunctionDeclaration'
  ) {
    return null;
  }
  if (fn.body.type !== 'BlockStatement') return resolve(fn.body);
  const returns = fn.body.body.filter((st) => st.type === 'ReturnStatement');
  const only = returns.length === 1 ? returns[0] : undefined;
  return only?.type === 'ReturnStatement' && only.argument ? resolve(only.argument) : null;
}

/** Best-effort textual name of the cookie, used only to decide whether it looks session-like. */
function cookieLabel(
  node: Node,
  resolve: (n: Node) => Node,
  parents: readonly Node[],
): string | null {
  const resolved = resolve(node);
  const literal = stringValue(resolved);
  if (literal !== null) return literal;
  if (resolved.type === 'TemplateLiteral') {
    return resolved.quasis.map((q) => q.value.cooked ?? q.value.raw).join('');
  }
  // A parameter (`set(name, …)`) says nothing about the cookie.
  if (node.type === 'Identifier' && lookup(node.name, parents)?.kind === 'opaque') return null;
  // `SESSION_COOKIE`, `COOKIE_NAMES.session`, `config.sessionCookie`, … → judge by the identifier text.
  return dottedName(node) ?? (node.type === 'Identifier' ? node.name : null);
}

interface Options {
  /** Per flag: what the options object says. */
  state: Record<Flag, OptionState>;
  /** `maxAge: 0` / `expires: new Date(0)`: the call deletes the cookie. */
  clears: boolean;
  /** Options came from something we cannot read (an imported object, a function call). */
  opaque: boolean;
}

/** Whether `value` weakens the flag: `false`, `0`, `null`, `undefined` or (for sameSite) `'none'`. */
function optionState(flag: Flag, value: Node, resolve: (n: Node) => Node): OptionState {
  const v = resolve(value);
  if (v.type === 'BooleanLiteral') return v.value ? 'ok' : 'weak';
  if (v.type === 'NumericLiteral' && flag !== 'sameSite') return v.value ? 'ok' : 'weak';
  if (v.type === 'NullLiteral' || (v.type === 'Identifier' && v.name === 'undefined'))
    return 'weak';
  if (flag === 'sameSite') {
    const s = stringValue(v);
    if (s !== null) return s.toLowerCase() === 'none' ? 'weak' : 'ok';
  }
  return 'ok';
}

function readOptions(node: Node | undefined, resolve: (n: Node) => Node): Options {
  const out: Options = {
    state: { httpOnly: 'absent', secure: 'absent', sameSite: 'absent' },
    clears: false,
    opaque: false,
  };
  if (!node) return out;
  /** An unreadable source may override whatever was set before it. */
  const markOpaque = (): void => {
    out.opaque = true;
    for (const flag of FLAGS) if (out.state[flag] === 'weak') out.state[flag] = 'unknown';
  };
  const merge = (objNode: Node, depth: number): void => {
    let obj = resolve(objNode);
    if (isCall(obj) && obj.arguments.length === 0 && obj.callee.type === 'Identifier') {
      // `cookieOptions()` where the helper is a local function returning an object literal
      const fn = resolve(obj.callee);
      const returned = returnedObject(fn, resolve);
      if (returned) obj = returned;
    }
    if (obj.type !== 'ObjectExpression') {
      markOpaque();
      out.opaque = true;
      return;
    }
    for (const prop of obj.properties) {
      if (prop.type === 'SpreadElement') {
        if (depth >= MAX_HOPS) markOpaque();
        else merge(prop.argument, depth + 1);
        continue;
      }
      if (prop.type !== 'ObjectProperty') {
        markOpaque(); // methods / getters
        continue;
      }
      const key = keyName(prop.key, prop.computed);
      if (key === 'httpOnly' || key === 'secure' || key === 'sameSite') {
        out.state[key] = optionState(key, prop.value, resolve);
      } else if (key === 'maxAge') {
        const v = resolve(prop.value);
        if (v.type === 'NumericLiteral' && v.value <= 0) out.clears = true;
        if (v.type === 'UnaryExpression' && v.operator === '-') out.clears = true;
      } else if (key === 'expires') {
        const v = resolve(prop.value);
        const arg = v.type === 'NewExpression' ? v.arguments[0] : undefined;
        if (
          v.type === 'NewExpression' &&
          v.callee.type === 'Identifier' &&
          v.callee.name === 'Date' &&
          ((arg?.type === 'NumericLiteral' && arg.value === 0) ||
            (arg?.type === 'StringLiteral' && arg.value.startsWith('1970')))
        ) {
          out.clears = true;
        }
      } else if (key === null) {
        markOpaque(); // computed key we cannot read
      }
    }
  };
  merge(node, 0);
  return out;
}

const FLAG_TEXT: Record<Flag, { missing: string; weak: string }> = {
  httpOnly: {
    missing: 'no `httpOnly` (page scripts, including injected ones, can read it)',
    weak: '`httpOnly` is disabled (page scripts, including injected ones, can read it)',
  },
  secure: {
    missing: 'no `secure` (it is also sent over plain HTTP)',
    weak: '`secure` is disabled (it is also sent over plain HTTP)',
  },
  sameSite: {
    missing: 'no `sameSite` (set it explicitly instead of relying on the browser default)',
    weak: '`sameSite` is `none` / disabled (it is sent on every cross-site request)',
  },
};

export const insecureCookies: Rule = {
  id: 'NA012',
  name: 'insecure-cookies',
  title: 'Session cookie set without httpOnly, secure or sameSite',
  severity: 'medium',
  description:
    'Cookies that carry a session or token must be `httpOnly` (invisible to JavaScript, so an XSS bug cannot steal the session), `secure` (never sent over plain HTTP) and `sameSite` (not attached to cross-site requests, which blunts CSRF). Next.js sets none of these for you: `cookies().set(name, value)` produces a plain, script-readable cookie.',
  fix: "Pass all three flags: `cookies().set('session', token, { httpOnly: true, secure: true, sameSite: 'lax', path: '/' })`. Use `sameSite: 'strict'` for admin sessions.",
  run(ctx) {
    const findings: RawFinding[] = [];
    for (const rel of ctx.sourceFiles) {
      const text = ctx.readText(rel);
      if (!text || !/\.set\s*\(/.test(text) || !/cookies/.test(text)) continue;
      const file = ctx.parse(rel);
      if (!file) continue;
      const imports = headersImports(file);

      walk(file.ast.program, (node, parents) => {
        if (!isCall(node)) return;
        const resolve = resolver(parents);

        /** `cookies()` / `await cookies()` / `headers.cookies()` straight from `next/headers`. */
        const isCookiesCall = (n: Node): boolean => {
          const c = stripAwait(n);
          if (!isCall(c)) return false;
          const fn = unwrap(c.callee);
          if (fn.type === 'Identifier') {
            return imports.fns.has(fn.name) && lookup(fn.name, parents) === null;
          }
          return (
            fn.type === 'MemberExpression' &&
            fn.object.type === 'Identifier' &&
            imports.namespaces.has(fn.object.name) &&
            keyName(fn.property, fn.computed) === 'cookies'
          );
        };
        /** Identifier (possibly through aliases) bound to a `cookies()` result in scope. */
        const isStore = (n: Node, depth = 0): boolean => {
          if (n.type !== 'Identifier' || depth > MAX_HOPS) return false;
          const found = lookup(n.name, parents);
          if (found?.kind !== 'value') return false;
          return isCookiesCall(found.node) || isStore(stripAwait(found.node), depth + 1);
        };
        /**
         * Receivers whose `.set()` emits a `Set-Cookie` header: `cookies()`, a variable holding
         * it, or a response's `.cookies` (`response.cookies`, `NextResponse.next().cookies`).
         * `request.cookies.set` only changes the incoming request seen by later handlers.
         */
        const isSetCookieJar = (receiver: Node): boolean => {
          const r = stripAwait(receiver);
          if (isCookiesCall(r) || isStore(r)) return true;
          if (r.type === 'MemberExpression' && keyName(r.property, r.computed) === 'cookies') {
            const owner = stripAwait(r.object);
            const ownerName =
              owner.type === 'Identifier'
                ? owner.name
                : owner.type === 'MemberExpression'
                  ? keyName(owner.property, owner.computed)
                  : null;
            return !(ownerName !== null && /req/i.test(ownerName));
          }
          return false;
        };

        const callee = unwrap(node.callee);
        if (callee.type !== 'MemberExpression' && callee.type !== 'OptionalMemberExpression')
          return;
        if (keyName(callee.property, callee.computed) !== 'set') return;
        if (!isSetCookieJar(callee.object)) return;

        const args = firstArgs(node.arguments);
        const first = args[0] ? resolve(args[0]) : undefined;
        let nameNode: Node | undefined;
        let valueNode: Node | undefined;
        let optionsNode: Node | undefined;
        if (first && first.type === 'ObjectExpression' && args.length === 1) {
          // `cookies().set({ name, value, httpOnly, … })`
          const props = new Map<string, Node>();
          for (const p of first.properties) {
            if (p.type === 'ObjectProperty') {
              const k = keyName(p.key, p.computed);
              if (k) props.set(k, p.value);
            }
          }
          nameNode = props.get('name');
          valueNode = props.get('value');
          optionsNode = first;
        } else {
          nameNode = args[0];
          valueNode = args[1];
          optionsNode = args[2];
        }
        if (!nameNode) return;

        const label = cookieLabel(nameNode, resolve, parents);
        if (label === null || !isSessionLike(label)) return;
        const value = valueNode ? resolve(valueNode) : undefined;
        if (value && stringValue(value) === '') return; // clearing the cookie

        const options = readOptions(optionsNode, resolve);
        if (options.clears) return;

        const problems: string[] = [];
        let severity: Severity = 'low';
        for (const flag of FLAGS) {
          const state = options.state[flag];
          if (state === 'weak') problems.push(FLAG_TEXT[flag].weak);
          else if (state === 'absent' && !options.opaque) problems.push(FLAG_TEXT[flag].missing);
          else continue;
          if (flag === 'httpOnly') severity = 'medium';
        }
        if (problems.length === 0) return;

        const shown = stringValue(resolve(nameNode)) ?? label;
        findings.push({
          file: rel,
          line: lineOf(node),
          column: columnOf(node),
          severity,
          message: `Cookie \`${shown}\` looks like a session/token cookie: ${problems.join('; ')}`,
        });
      });
    }
    return findings;
  },
};

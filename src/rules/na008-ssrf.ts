import {
  columnOf,
  hasDirective,
  isCall,
  keyName,
  lineOf,
  unwrap,
  walk,
  type Node,
  type ParsedFile,
} from '../ast.js';
import type { RawFinding, Rule } from '../types.js';
import { Taint, boundNames, guardRanges, isGuarded } from './na007-open-redirect.js';

/** Packages whose default export (or named export) is an HTTP client callable with a URL. */
const HTTP_CLIENTS = new Set(['axios', 'got', 'ky', 'undici', 'node-fetch', 'ofetch', 'needle']);
/** Methods of those clients (`axios.get(url)`) that take the URL as the first argument. */
const CLIENT_METHODS = new Set([
  'get',
  'post',
  'put',
  'patch',
  'delete',
  'head',
  'options',
  'request',
  'fetch',
  'stream',
]);

/** Local names bound to an HTTP client import, and local names that shadow the global `fetch`. */
function clientBindings(file: ParsedFile): { clients: Set<string>; fetches: Set<string> } {
  const clients = new Set<string>();
  const fetches = new Set<string>();
  let globalFetch = true;
  for (const stmt of file.ast.program.body) {
    if (stmt.type === 'ImportDeclaration') {
      const source = stmt.source.value.replace(/^node:/, '');
      const known = HTTP_CLIENTS.has(source);
      for (const spec of stmt.specifiers) {
        const local = spec.local.name;
        if (local === 'fetch') globalFetch = false;
        if (!known) continue;
        if (spec.type === 'ImportSpecifier') {
          const imported =
            spec.imported.type === 'Identifier' ? spec.imported.name : spec.imported.value;
          // `import { fetch, request } from 'undici'` are callable with a URL.
          if (['fetch', 'request', 'got', 'ofetch', 'ky'].includes(imported)) {
            fetches.add(local);
            if (imported !== 'fetch' && imported !== 'request') clients.add(local);
          } else if (imported === 'default') clients.add(local);
        } else {
          clients.add(local);
          // `got(url)`, `axios(url)`, `ky(url)`, `ofetch(url)` are callable directly.
          fetches.add(local);
        }
      }
    } else if (
      (stmt.type === 'FunctionDeclaration' || stmt.type === 'ClassDeclaration') &&
      stmt.id?.name === 'fetch'
    ) {
      globalFetch = false;
    } else if (
      stmt.type === 'VariableDeclaration' &&
      stmt.declarations.some((d) => boundNames(d.id).includes('fetch'))
    ) {
      globalFetch = false;
    }
  }
  if (globalFetch) {
    // A parameter called `fetch` shadows the global somewhere in the file; stay quiet.
    walk(file.ast.program, (node) => {
      if (
        node.type === 'FunctionDeclaration' ||
        node.type === 'FunctionExpression' ||
        node.type === 'ArrowFunctionExpression'
      ) {
        if (node.params.some((p) => boundNames(p).includes('fetch'))) globalFetch = false;
      }
    });
  }
  if (globalFetch) fetches.add('fetch');
  return { clients, fetches };
}

export const ssrf: Rule = {
  id: 'NA008',
  name: 'ssrf',
  title: 'Server-side request to a user-controlled URL',
  severity: 'high',
  description:
    'Passing a value from the request body, query string, route params or form data to fetch() (or axios, got, undici, …) on the server lets an attacker make your server call any URL: internal services, cloud metadata endpoints (169.254.169.254), localhost admin ports.',
  fix: 'Never fetch a URL taken from the request. Map the input to a known destination (an allowlist of hosts, or an id you look up), or build the URL from a fixed base (`https://api.example.com/items/${encodeURIComponent(id)}`) and block private IP ranges.',
  run(ctx) {
    const findings: RawFinding[] = [];
    for (const rel of ctx.sourceFiles) {
      const text = ctx.readText(rel);
      if (!text || !/\b(fetch|axios|got|ky|undici|ofetch|needle)\b/.test(text)) continue;
      const file = ctx.parse(rel);
      // Client components run in the visitor's browser: fetching there is not SSRF.
      if (!file || hasDirective(file.ast.program, 'use client')) continue;
      const { clients, fetches } = clientBindings(file);
      if (clients.size === 0 && fetches.size === 0) continue;

      for (const unit of scopeUnits(file)) {
        const taint = new Taint(unit.file);
        const ranges = guardRanges(unit.file, taint);
        for (const focus of unit.focus) {
          walk(focus, (node) => {
            if (!isCall(node)) return;
            const callee = unwrap(node.callee);
            let fn: string | undefined;
            if (callee.type === 'Identifier' && fetches.has(callee.name)) {
              fn = callee.name;
            } else if (
              callee.type === 'MemberExpression' &&
              callee.object.type === 'Identifier' &&
              clients.has(callee.object.name) &&
              CLIENT_METHODS.has(keyName(callee.property, callee.computed) ?? '')
            ) {
              fn = `${callee.object.name}.${keyName(callee.property, callee.computed)}`;
            }
            const first = node.arguments[0];
            if (
              !fn ||
              !first ||
              first.type === 'SpreadElement' ||
              first.type === 'ArgumentPlaceholder'
            ) {
              return;
            }
            for (const arg of urlArguments(first)) {
              const source = taint.taintSource(arg, file.code);
              if (source === null || isGuarded(arg, taint, ranges)) continue;
              findings.push({
                file: rel,
                line: lineOf(node),
                column: columnOf(node),
                message: `${fn}() requests a URL derived from request data (\`${source}\`); an attacker can make the server call internal or arbitrary hosts`,
              });
              break;
            }
          });
        }
      }
    }
    return findings;
  },
};

/** The expressions that decide the URL: the argument itself, `new Request(url)` or `{ url }`. */
function urlArguments(arg: Node): Node[] {
  const node = unwrap(arg);
  if (
    node.type === 'NewExpression' &&
    node.callee.type === 'Identifier' &&
    node.callee.name === 'Request'
  ) {
    const inner = node.arguments[0];
    return inner && inner.type !== 'SpreadElement' && inner.type !== 'ArgumentPlaceholder'
      ? [inner]
      : [];
  }
  if (node.type === 'ObjectExpression') {
    const out: Node[] = [];
    for (const prop of node.properties) {
      if (
        prop.type === 'ObjectProperty' &&
        ['url', 'baseURL', 'prefixUrl'].includes(keyName(prop.key, prop.computed) ?? '')
      ) {
        out.push(prop.value);
      }
    }
    return out;
  }
  return [node];
}

const isFunctionLike = (node: Node | null | undefined): boolean =>
  !!node &&
  (node.type === 'FunctionDeclaration' ||
    node.type === 'FunctionExpression' ||
    node.type === 'ArrowFunctionExpression');

/** A top-level statement that declares a function (possibly exported). */
function isFunctionStatement(stmt: Node): boolean {
  const decl =
    stmt.type === 'ExportNamedDeclaration' || stmt.type === 'ExportDefaultDeclaration'
      ? stmt.declaration
      : stmt;
  if (!decl) return false;
  if (isFunctionLike(decl)) return true;
  return (
    decl.type === 'VariableDeclaration' &&
    decl.declarations.some((d) => isFunctionLike(d.init ? unwrap(d.init) : null))
  );
}

interface ScopeUnit {
  /** Pseudo file holding the shared top-level statements plus one function. */
  file: ParsedFile;
  /** Statements whose calls are checked in this unit. */
  focus: Node[];
}

/**
 * Splits a file into one unit per top-level function, so a `url` read from the request in one
 * handler is not mistaken for an unrelated `url` in another. Top-level constants (allowlists)
 * stay visible to every unit.
 */
function scopeUnits(file: ParsedFile): ScopeUnit[] {
  const body = file.ast.program.body;
  const shared = body.filter((s) => !isFunctionStatement(s));
  const make = (stmts: Node[]): ParsedFile => ({
    ...file,
    ast: { ...file.ast, program: { ...file.ast.program, body: stmts as typeof body } },
  });
  const units: ScopeUnit[] = [{ file: make(shared), focus: shared }];
  for (const stmt of body) {
    if (!isFunctionStatement(stmt)) continue;
    units.push({ file: make([...shared, stmt]), focus: [stmt] });
  }
  return units;
}

import { parse, type ParserPlugin } from '@babel/parser';
import type * as t from '@babel/types';

export type Node = t.Node;
export type { t };

export interface ParsedFile {
  /** Project-relative POSIX path. */
  rel: string;
  code: string;
  ast: t.File;
}

const SKIP_KEYS = new Set([
  'loc',
  'start',
  'end',
  'extra',
  'leadingComments',
  'trailingComments',
  'innerComments',
  'comments',
  'tokens',
  'range',
]);

/** Parse JS/TS/JSX/TSX source. Returns `null` when the file cannot be parsed at all. */
export function parseSource(code: string, filename: string): t.File | null {
  const isTs = /\.(c|m)?tsx?$/.test(filename);
  const isTsx = filename.endsWith('.tsx');
  const plugins: ParserPlugin[] = ['decorators-legacy', 'importAttributes'];
  if (isTs) {
    plugins.push('typescript');
    if (isTsx) plugins.push('jsx');
  } else {
    plugins.push('jsx');
  }
  try {
    return parse(code, {
      sourceType: 'unambiguous',
      plugins,
      errorRecovery: true,
      allowReturnOutsideFunction: true,
      allowAwaitOutsideFunction: true,
      allowImportExportEverywhere: true,
      allowUndeclaredExports: true,
    });
  } catch {
    return null;
  }
}

function isNode(value: unknown): value is Node {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as { type?: unknown }).type === 'string'
  );
}

/**
 * Depth-first walk over every AST node. Return `false` from `enter` to skip a node's children.
 * `parents` is the ancestor chain (closest last) and must not be mutated.
 */
export function walk(
  root: Node,
  enter: (node: Node, parents: readonly Node[]) => void | boolean,
): void {
  const parents: Node[] = [];
  const visit = (node: Node): void => {
    if (enter(node, parents) === false) return;
    parents.push(node);
    for (const key of Object.keys(node)) {
      if (SKIP_KEYS.has(key)) continue;
      const value = (node as unknown as Record<string, unknown>)[key];
      if (Array.isArray(value)) {
        for (const child of value) if (isNode(child)) visit(child);
      } else if (isNode(value)) {
        visit(value);
      }
    }
    parents.pop();
  };
  visit(root);
}

/** Collect every node matching a predicate. */
export function findAll<T extends Node>(root: Node, predicate: (node: Node) => node is T): T[] {
  const out: T[] = [];
  walk(root, (node) => {
    if (predicate(node)) out.push(node);
  });
  return out;
}

export function lineOf(node: Node): number {
  return node.loc?.start.line ?? 1;
}

export function columnOf(node: Node): number {
  return (node.loc?.start.column ?? 0) + 1;
}

/** Static string value of a string literal or expression-free template literal. */
export function stringValue(node: Node | null | undefined): string | null {
  if (!node) return null;
  if (node.type === 'StringLiteral') return node.value;
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0) {
    return node.quasis.map((q) => q.value.cooked ?? q.value.raw).join('');
  }
  return null;
}

/** Property key name of an object property / member access, if statically known. */
export function keyName(node: Node | null | undefined, computed = false): string | null {
  if (!node) return null;
  if (node.type === 'Identifier' && !computed) return node.name;
  if (node.type === 'PrivateName') return node.id.name;
  return stringValue(node);
}

/**
 * Dotted name of a callee/member expression, e.g. `prisma.user.update`,
 * `cookies().get`, `DOMPurify.sanitize`. Returns `null` for dynamic shapes.
 */
export function dottedName(node: Node | null | undefined): string | null {
  if (!node) return null;
  switch (node.type) {
    case 'Identifier':
      return node.name;
    case 'ThisExpression':
      return 'this';
    case 'Super':
      return 'super';
    case 'MemberExpression':
    case 'OptionalMemberExpression': {
      const obj = dottedName(node.object);
      const prop = keyName(node.property, node.computed);
      if (obj === null || prop === null) return prop;
      return `${obj}.${prop}`;
    }
    case 'CallExpression':
    case 'OptionalCallExpression': {
      const callee = dottedName(node.callee);
      return callee === null ? null : `${callee}()`;
    }
    case 'AwaitExpression':
      return dottedName(node.argument);
    case 'TSNonNullExpression':
    case 'TSAsExpression':
    case 'TSSatisfiesExpression':
    case 'ParenthesizedExpression':
      return dottedName(node.expression);
    default:
      return null;
  }
}

/** Last segment of a call's callee (`prisma.user.update(...)` → `update`). */
export function calleeName(call: t.CallExpression | t.OptionalCallExpression): string | null {
  const callee = call.callee;
  if (callee.type === 'Identifier') return callee.name;
  if (callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') {
    return keyName(callee.property, callee.computed);
  }
  if (callee.type === 'V8IntrinsicIdentifier') return null;
  return null;
}

export function isCall(node: Node): node is t.CallExpression | t.OptionalCallExpression {
  return node.type === 'CallExpression' || node.type === 'OptionalCallExpression';
}

export type FunctionNode = t.FunctionDeclaration | t.FunctionExpression | t.ArrowFunctionExpression;

export function isFunction(node: Node | null | undefined): node is FunctionNode {
  return (
    !!node &&
    (node.type === 'FunctionDeclaration' ||
      node.type === 'FunctionExpression' ||
      node.type === 'ArrowFunctionExpression')
  );
}

/** Strip wrappers like `as`, `satisfies`, `!` and parentheses. */
export function unwrap(node: Node): Node {
  let current = node;
  while (
    current.type === 'TSAsExpression' ||
    current.type === 'TSSatisfiesExpression' ||
    current.type === 'TSNonNullExpression' ||
    current.type === 'ParenthesizedExpression' ||
    current.type === 'TSTypeAssertion'
  ) {
    current = current.expression;
  }
  return current;
}

export function hasDirective(
  body: t.Program | t.BlockStatement | t.Expression | null | undefined,
  value: string,
): boolean {
  if (!body || (body.type !== 'Program' && body.type !== 'BlockStatement')) return false;
  return body.directives.some((d) => d.value.value === value);
}

/** Top-level `const x = ...` / `function x() {}` declarations, keyed by name. */
export function topLevelBindings(ast: t.File): Map<string, Node> {
  const bindings = new Map<string, Node>();
  const addDeclaration = (decl: Node | null | undefined): void => {
    if (!decl) return;
    if (decl.type === 'FunctionDeclaration' && decl.id) bindings.set(decl.id.name, decl);
    if (decl.type === 'VariableDeclaration') {
      for (const d of decl.declarations) {
        if (d.id.type === 'Identifier' && d.init) bindings.set(d.id.name, d.init);
      }
    }
  };
  for (const stmt of ast.program.body) {
    if (stmt.type === 'ExportNamedDeclaration' || stmt.type === 'ExportDefaultDeclaration') {
      addDeclaration(stmt.declaration);
    } else {
      addDeclaration(stmt);
    }
  }
  return bindings;
}

/** Convert a simple wildcard pattern (`verify*`) into a matcher. Case-sensitive. */
export function wildcardMatcher(patterns: readonly string[]): (name: string) => boolean {
  const exact = new Set<string>();
  const regexes: RegExp[] = [];
  for (const pattern of patterns) {
    if (!pattern.includes('*')) {
      exact.add(pattern);
      continue;
    }
    const source = pattern
      .split('*')
      .map((part) => part.replace(/[.+?^${}()|[\]\\]/g, '\\$&'))
      .join('.*');
    regexes.push(new RegExp(`^${source}$`));
  }
  return (name: string) => exact.has(name) || regexes.some((re) => re.test(name));
}

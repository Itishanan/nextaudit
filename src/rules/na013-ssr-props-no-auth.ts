import {
  calleeName,
  columnOf,
  dottedName,
  isCall,
  isFunction,
  keyName,
  lineOf,
  unwrap,
  walk,
  type Node,
  type ParsedFile,
} from '../ast.js';
import { pagesDirs, pagesRoutePath } from '../project.js';
import type { RawFinding, Rule } from '../types.js';

/** Route segments that hold per-user or admin-only pages. */
const SENSITIVE_SEGMENT =
  /^(admin|administrator|dashboard|account|accounts|settings|billing|orders|invoices|payments|internal|private)$/i;

/** Pre-login pages under an otherwise sensitive path (`/account/login`). */
const PUBLIC_SEGMENT =
  /^(login|log-in|signin|sign-in|signup|sign-up|register|forgot|forgot-password|reset|reset-password|verify|callback|logout)$/i;

/** ORM / driver methods that read rows. */
const READ_METHODS = new Set([
  'findMany',
  'findUnique',
  'findUniqueOrThrow',
  'findFirst',
  'findFirstOrThrow',
  'findOne',
  'findAll',
  'findById',
  'findByPk',
  'findAndCountAll',
  'countDocuments',
  '$queryRaw',
  '$queryRawUnsafe',
  'queryRaw',
]);

/** Whole receivers that are not data-layer clients (`_.groupBy`, `cookies.get`, ...). */
const NON_DATA_RECEIVER =
  /^(cookies|headers|searchParams|params|query|url|map|set|cache|console|_|lodash|Object|Array)(\(\))?$/;

/** Field names that must never be sent to the browser. */
const SENSITIVE_FIELD =
  /^(password|passwd|passwordHash|password_hash|hashedPassword|hashed_password|passwordDigest|apiKey|api_key|apiSecret|secret|refreshToken|refresh_token|privateKey|private_key|sessionToken|session_token|ssn|totpSecret|mfaSecret)$/;

export interface SsrFunction {
  /** The handler (or wrapper call) whose body is analysed. */
  node: Node;
  /** Node the finding is reported on. */
  reportNode: Node;
}

/** Find `getServerSideProps` exported from a Pages Router file. */
export function findGetServerSideProps(file: ParsedFile): SsrFunction | null {
  const body = file.ast.program.body;
  const locals = new Map<string, SsrFunction>();
  for (const stmt of body) {
    if (stmt.type === 'FunctionDeclaration' && stmt.id) {
      locals.set(stmt.id.name, { node: stmt, reportNode: stmt });
    } else if (stmt.type === 'VariableDeclaration') {
      for (const d of stmt.declarations) {
        if (d.id.type === 'Identifier' && d.init) {
          locals.set(d.id.name, { node: unwrap(d.init), reportNode: d });
        }
      }
    }
  }
  for (const stmt of body) {
    if (stmt.type !== 'ExportNamedDeclaration' || stmt.source) continue;
    const decl = stmt.declaration;
    if (decl?.type === 'FunctionDeclaration' && decl.id?.name === 'getServerSideProps') {
      return { node: decl, reportNode: decl };
    }
    if (decl?.type === 'VariableDeclaration') {
      for (const d of decl.declarations) {
        if (d.id.type === 'Identifier' && d.id.name === 'getServerSideProps' && d.init) {
          return { node: unwrap(d.init), reportNode: d };
        }
      }
    }
    for (const spec of stmt.specifiers) {
      if (spec.type !== 'ExportSpecifier') continue;
      const exported =
        spec.exported.type === 'Identifier' ? spec.exported.name : spec.exported.value;
      if (exported === 'getServerSideProps') {
        const local = locals.get(spec.local.name);
        if (local) return local;
      }
    }
  }
  return null;
}

/** First data-layer read (Prisma, Sequelize, Mongoose, Supabase, Firebase, raw SQL) inside `fn`. */
function findDataRead(fn: Node): string | null {
  let result: string | null = null;
  walk(fn, (node) => {
    if (result) return false;
    if (!isCall(node)) return undefined;
    const name = calleeName(node);
    if (!name) return undefined;
    const full = dottedName(node.callee) ?? name;
    const isMember =
      node.callee.type === 'MemberExpression' || node.callee.type === 'OptionalMemberExpression';
    if (!isMember) {
      if (name === 'getDoc' || name === 'getDocs') result = `${name}()`;
      return undefined;
    }
    const receiver = full.slice(0, Math.max(0, full.length - name.length - 1));
    if (NON_DATA_RECEIVER.test(receiver)) return undefined;
    if (READ_METHODS.has(name)) {
      result = `${full}()`;
    } else if (name === 'select' && /\.from\(\)$/.test(receiver)) {
      result = `${full}()`;
    } else if (name === 'find' && /^[A-Z]\w*$/.test(receiver)) {
      // Mongoose `User.find({})`: a capitalised model, not `array.find`.
      result = `${full}()`;
    }
    return undefined;
  });
  return result;
}

/** Does the function read the session from `req` or use an SSR session wrapper? */
function usesRequestSession(fn: Node): boolean {
  let found = false;
  walk(fn, (node) => {
    if (found) return false;
    if (isCall(node)) {
      const name = calleeName(node);
      if (name && /^with\w*(Ssr|Auth|Session)\w*$/i.test(name)) {
        found = true;
        return false;
      }
    }
    if (node.type === 'MemberExpression' || node.type === 'OptionalMemberExpression') {
      const prop = keyName(node.property, node.computed);
      const obj = dottedName(node.object);
      if (prop && obj && /(^|\.)req$/.test(obj) && ['session', 'user', 'auth'].includes(prop)) {
        found = true;
        return false;
      }
    }
    return undefined;
  });
  return found;
}

/** Values that strip or replace a field instead of sending it: `undefined`, `null`, `void 0`, literals. */
function isHarmlessValue(node: Node): boolean {
  const value = unwrap(node);
  if (value.type === 'Identifier' && value.name === 'undefined') return true;
  if (value.type === 'UnaryExpression' && ['void', '!'].includes(value.operator)) return true;
  if (
    value.type === 'NullLiteral' ||
    value.type === 'BooleanLiteral' ||
    value.type === 'StringLiteral' ||
    value.type === 'NumericLiteral'
  ) {
    return true;
  }
  if (value.type === 'TemplateLiteral') return value.expressions.length === 0;
  // `process.env.NEXT_PUBLIC_*` is public by definition.
  return /(^|\.)process\.env\.NEXT_PUBLIC_/.test(dottedName(value) ?? '');
}

/** Every `props` value returned from the handler (`return { props: ... }`), including ternary branches. */
function returnedProps(fn: Node): Node[] {
  const out: Node[] = [];
  const consider = (expr: Node | null | undefined): void => {
    if (!expr) return;
    const value = unwrap(expr);
    if (value.type === 'ConditionalExpression') {
      consider(value.consequent);
      consider(value.alternate);
    } else if (value.type === 'LogicalExpression') {
      consider(value.right);
    } else if (value.type === 'ObjectExpression') {
      for (const prop of value.properties) {
        if (prop.type === 'ObjectProperty' && keyName(prop.key, prop.computed) === 'props') {
          out.push(prop.value);
        }
      }
    }
  };
  // Resolve `return { props }` / `props: data` to a local `const` object defined in the handler.
  const locals = new Map<string, Node>();
  walk(fn, (node) => {
    if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier' && node.init) {
      locals.set(node.id.name, node.init);
    }
  });
  const resolve = (node: Node): Node => {
    const value = unwrap(node);
    if (value.type === 'Identifier') {
      const local = locals.get(value.name);
      if (local && unwrap(local).type === 'ObjectExpression') return local;
    }
    return node;
  };
  walk(fn, (node, parents) => {
    // Skip callbacks nested in the handler (`rows.map((r) => ({ props: r }))`).
    if (isFunction(node) && node !== fn && !isDirectWrapperArg(node, parents)) return false;
    if (node.type === 'ReturnStatement') consider(node.argument);
    if (node.type === 'ArrowFunctionExpression' && node.body.type !== 'BlockStatement') {
      consider(node.body);
    }
    return undefined;
  });
  return out.map(resolve);
}

/**
 * Is `node` the handler passed to a wrapper (`withX(async () => ...)`, `withX({ getServerSideProps() {} })`)
 * rather than an inner callback?
 */
function isDirectWrapperArg(node: Node, parents: readonly Node[]): boolean {
  const parent = parents[parents.length - 1];
  if (!parent) return false;
  if (isCall(parent) && parent.arguments.includes(node as never)) {
    return /^with[A-Z]/.test(calleeName(parent) ?? '');
  }
  if (parent.type === 'ObjectProperty' || parent.type === 'ObjectMethod') {
    const grand = parents[parents.length - 2];
    const wrapper = parents[parents.length - 3];
    return (
      grand?.type === 'ObjectExpression' &&
      wrapper !== undefined &&
      isCall(wrapper) &&
      /^with[A-Z]/.test(calleeName(wrapper) ?? '')
    );
  }
  return false;
}

/** Is a member read only used to test presence or compare (no value reaches the browser)? */
function isPresenceOnly(node: Node, parents: readonly Node[]): boolean {
  const parent = parents[parents.length - 1];
  if (!parent) return false;
  if (parent.type === 'UnaryExpression')
    return parent.operator === '!' || parent.operator === 'typeof';
  if (parent.type === 'BinaryExpression') {
    return ['===', '!==', '==', '!='].includes(parent.operator);
  }
  if (parent.type === 'ConditionalExpression') return parent.test === node;
  // `user.password.length`
  if (parent.type === 'MemberExpression' || parent.type === 'OptionalMemberExpression') {
    return parent.object === node;
  }
  // `Boolean(user.password)`, `bcrypt.compare(input, user.password)`, `verify(user.password, ...)`
  if (isCall(parent)) {
    const name = calleeName(parent) ?? '';
    return name === 'Boolean' || /^(compare|verify|check|validate|isMatch)/i.test(name);
  }
  return false;
}

/** First sensitive field sent to the browser inside a `props` value. */
function findSensitiveProp(props: Node): { name: string; node: Node } | null {
  let result: { name: string; node: Node } | null = null;
  walk(props, (node, parents) => {
    if (result) return false;
    if (node.type === 'ObjectProperty') {
      const key = keyName(node.key, node.computed);
      if (key && SENSITIVE_FIELD.test(key)) {
        if (!isHarmlessValue(node.value)) result = { name: key, node };
        return false;
      }
    }
    if (node.type === 'MemberExpression' || node.type === 'OptionalMemberExpression') {
      const prop = keyName(node.property, node.computed);
      if (prop && SENSITIVE_FIELD.test(prop) && !isPresenceOnly(node, parents)) {
        result = { name: prop, node };
        return false;
      }
    }
    return undefined;
  });
  return result;
}

function isSensitiveRoute(route: string): boolean {
  const segments = route.split('/').filter(Boolean);
  // Dynamic segments (`[admin]`) are parameter names, not page names.
  const named = segments.filter((segment) => !segment.startsWith('['));
  if (named.some((segment) => PUBLIC_SEGMENT.test(segment))) return false;
  return named.some((segment) => SENSITIVE_SEGMENT.test(segment));
}

export const ssrPropsNoAuth: Rule = {
  id: 'NA013',
  name: 'ssr-props-no-auth',
  title: 'getServerSideProps exposes sensitive data without an auth check',
  severity: 'high',
  description:
    'getServerSideProps runs on the server for every request, and whatever it returns in `props` is embedded in the page HTML (and the `_next/data` JSON endpoint). Pages that load per-user or admin data there must authenticate the visitor first, and secrets such as password hashes or API tokens must never be returned.',
  fix: 'Check the session at the top of getServerSideProps and redirect or return `{ notFound: true }` when the visitor is not allowed; return only the fields the page needs (use `select` instead of whole rows).',
  run(ctx) {
    const findings: RawFinding[] = [];
    for (const dir of pagesDirs(ctx.files)) {
      for (const rel of ctx.sourceFiles) {
        if (!rel.startsWith(`${dir}/`) || rel.startsWith(`${dir}/api/`)) continue;
        const route = pagesRoutePath(rel);
        if (!route || rel.split('/').some((segment) => segment.startsWith('_'))) continue;
        const text = ctx.readText(rel);
        if (!text || !text.includes('getServerSideProps')) continue;
        const file = ctx.parse(rel);
        if (!file) continue;
        const ssr = findGetServerSideProps(file);
        if (!ssr) continue;

        const sensitive = returnedProps(ssr.node)
          .map((props) => findSensitiveProp(props))
          .find((hit) => hit !== null);
        if (sensitive) {
          findings.push({
            file: rel,
            line: lineOf(sensitive.node),
            column: columnOf(sensitive.node),
            message: `getServerSideProps for \`${route}\` returns \`${sensitive.name}\` in props; it is serialized into the page HTML and visible to the visitor`,
          });
          continue;
        }

        if (!isSensitiveRoute(route)) continue;
        const read = findDataRead(ssr.node);
        if (!read) continue;
        if (ctx.checksAuth(rel, ssr.node) || usesRequestSession(ssr.node)) continue;
        findings.push({
          file: rel,
          line: lineOf(ssr.reportNode),
          column: columnOf(ssr.reportNode),
          message: `getServerSideProps for \`${route}\` loads data with ${read} without checking the session or user; anyone can request the page (and its \`_next/data\` JSON)`,
        });
      }
    }
    return findings;
  },
};

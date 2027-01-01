import {
  calleeName,
  columnOf,
  dottedName,
  isCall,
  isFunction,
  lineOf,
  stringValue,
  topLevelBindings,
  unwrap,
  walk,
  type Node,
  type ParsedFile,
} from '../ast.js';
import { pagesDirs, pagesRoutePath, type ProjectContext } from '../project.js';
import type { RawFinding, Rule } from '../types.js';
import {
  importsNextConnect,
  routerRegistrations,
  type RouterRegistration,
} from './next-connect.js';
import { pagesApiEndpoint } from './na003-middleware-only-auth.js';
import { findMutation } from './server-actions.js';

/** Routes that are public on purpose: they create accounts and sessions, or receive third-party callbacks. */
const PUBLIC_ROUTE =
  /(^|\/)(login|log-in|signin|sign-in|signup|sign-up|register|forgot|reset|verify|callback|webhooks?|contact|subscribe|newsletter|waitlist|auth|csrf|cron)(\/|-|_|$)/i;

const UNSAFE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/** One `req.method` branch of an API handler. */
export interface MethodBranch {
  methods: string[];
  /** The statements that run for those methods. */
  body: Node;
  /** Node the finding is reported on. */
  reportNode: Node;
}

/** `req.method`, `request.method`, or a bare `method` identifier (usually destructured from `req`). */
function isMethodRead(node: Node): boolean {
  const value = unwrap(node);
  if (value.type === 'Identifier') return value.name === 'method';
  if (value.type === 'MemberExpression' || value.type === 'OptionalMemberExpression') {
    return (
      !value.computed &&
      value.property.type === 'Identifier' &&
      value.property.name === 'method' &&
      /(^|\.)(req|request)$/.test(dottedName(value.object) ?? '')
    );
  }
  return false;
}

/**
 * Does the branch check the caller before `limit` (the first write)? Either an auth call or a hand-rolled
 * guard that answers 401 / 403.
 */
function branchGuards(ctx: ProjectContext, rel: string, body: Node, limit = Infinity): boolean {
  if (ctx.checksAuth(rel, body) && limit === Infinity) return true;
  let guarded = false;
  walk(body, (node) => {
    if (guarded || (node.start ?? 0) >= limit) return false;
    if (node.type === 'NumericLiteral' && (node.value === 401 || node.value === 403))
      guarded = true;
    else if (isCall(node) && ctx.checksAuth(rel, node)) guarded = true;
    return undefined;
  });
  return guarded;
}

const upper = (node: Node | null | undefined): string | null =>
  stringValue(node)?.toUpperCase() ?? null;

/** Methods selected by an `if` test; empty when the test is not a positive method comparison. */
function methodsInTest(test: Node): string[] {
  const expr = unwrap(test);
  if (expr.type === 'BinaryExpression' && (expr.operator === '===' || expr.operator === '==')) {
    const left = unwrap(expr.left);
    const right = unwrap(expr.right);
    const method = isMethodRead(left) ? upper(right) : isMethodRead(right) ? upper(left) : null;
    return method ? [method] : [];
  }
  if (expr.type === 'LogicalExpression' && expr.operator === '||') {
    const left = methodsInTest(expr.left);
    const right = methodsInTest(expr.right);
    // One side that is not a method comparison makes the whole test unknown.
    return left.length > 0 && right.length > 0 ? [...left, ...right] : [];
  }
  // ['POST', 'PUT'].includes(req.method)
  if (isCall(expr) && calleeName(expr) === 'includes') {
    const callee = expr.callee;
    const arg = expr.arguments[0];
    if (
      (callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') &&
      arg &&
      isMethodRead(arg)
    ) {
      const list = unwrap(callee.object);
      if (list.type === 'ArrayExpression') {
        const methods = list.elements.map((el) => (el ? upper(el) : null));
        return methods.every((m): m is string => m !== null) ? methods : [];
      }
    }
  }
  return [];
}

/** Collect `switch (req.method)` cases and `if (req.method === 'X')` blocks. */
export function methodBranches(handler: Node): MethodBranch[] {
  const branches: MethodBranch[] = [];
  walk(handler, (node) => {
    if (node.type === 'SwitchStatement' && isMethodRead(node.discriminant)) {
      let pending: string[] = [];
      for (const c of node.cases) {
        const label = c.test ? upper(c.test) : null;
        if (label) pending.push(label);
        // Empty `case 'POST':` falls through to the next case.
        if (c.consequent.length === 0) continue;
        if (pending.length > 0 && c.consequent.length > 0) {
          branches.push({
            methods: pending,
            body: {
              type: 'BlockStatement',
              body: c.consequent,
              directives: [],
              start: c.consequent[0]?.start,
              end: c.consequent[c.consequent.length - 1]?.end,
            } as unknown as Node,
            reportNode: c,
          });
        }
        pending = [];
      }
      return undefined;
    }
    if (node.type === 'IfStatement') {
      const methods = methodsInTest(node.test);
      if (methods.length > 0) {
        branches.push({ methods, body: node.consequent, reportNode: node });
      }
    }
    return undefined;
  });
  // A branch nested in another collected branch is reported through the outer one only.
  return branches.filter(
    (b) =>
      !branches.some(
        (o) =>
          o !== b &&
          (o.body.start ?? 0) <= (b.body.start ?? 0) &&
          (o.body.end ?? 0) >= (b.body.end ?? 0) &&
          !((o.body.start ?? 0) === (b.body.start ?? 0) && (o.body.end ?? 0) === (b.body.end ?? 0)),
      ),
  );
}

/** The function that runs for each request, unwrapping `export default withX(handler)`. */
function handlerNode(file: ParsedFile, node: Node): Node {
  const bindings = topLevelBindings(file.ast);
  const resolve = (n: Node): Node => {
    const target = unwrap(n);
    return target.type === 'Identifier' ? unwrap(bindings.get(target.name) ?? target) : target;
  };
  let target = resolve(node);
  // `withLogging(handler)` / `withLogging(opts)(handler)`: analyse the function that is passed in.
  for (let depth = 0; depth < 4 && isCall(target); depth++) {
    const inner = target.arguments
      .map((arg) => resolve(arg as Node))
      .find((arg) => isFunction(arg));
    if (inner) return inner;
    const callee = unwrap(target.callee as Node);
    if (!isCall(callee)) break;
    target = callee;
  }
  return target;
}

/** The wrapper itself authenticates (`export default withAuth(handler)`, `withAuth(opts)(handler)`). */
function wrapperChecksAuth(
  ctx: ProjectContext,
  rel: string,
  file: ParsedFile,
  node: Node,
): boolean {
  const helpers = ctx.authHelpers(rel);
  let target = unwrap(node);
  if (target.type === 'Identifier') target = topLevelBindings(file.ast).get(target.name) ?? target;
  target = unwrap(target);
  while (isCall(target)) {
    const name = calleeName(target);
    const full = dottedName(target.callee);
    if ((name && (ctx.isAuthName(name) || helpers.has(name))) || (full && ctx.isAuthName(full))) {
      return true;
    }
    target = unwrap(target.callee as Node);
  }
  return false;
}

/** Does this `.use()` / `.get()` argument authenticate the caller (an auth helper, or a function that does or answers 401/403)? */
function registrationGuards(
  ctx: ProjectContext,
  rel: string,
  file: ParsedFile,
  arg: Node,
  limit = Infinity,
): boolean {
  const bindings = topLevelBindings(file.ast);
  const target = unwrap(arg);
  if (target.type === 'Identifier') {
    if (ctx.isAuthName(target.name) || ctx.authHelpers(rel).has(target.name)) return true;
    const bound = bindings.get(target.name);
    return bound ? branchGuards(ctx, rel, unwrap(bound), limit) : false;
  }
  return branchGuards(ctx, rel, target, limit);
}

/** The function bodies passed to a registration that we can look into. */
function inlineHandlers(file: ParsedFile, reg: RouterRegistration): Node[] {
  const bindings = topLevelBindings(file.ast);
  const out: Node[] = [];
  for (const arg of reg.args) {
    let target = unwrap(arg);
    if (target.type === 'Identifier') target = unwrap(bindings.get(target.name) ?? target);
    if (isFunction(target)) out.push(target);
  }
  return out;
}

/** `next-connect` routers: `nc().use(auth).get(list).post(create)`. */
function nextConnectFindings(
  ctx: ProjectContext,
  rel: string,
  file: ParsedFile,
  route: string,
  regs: RouterRegistration[],
): RawFinding[] {
  const findings: RawFinding[] = [];
  // `.use(auth)` only protects what is registered after it.
  const guardedBefore: boolean[] = [];
  let upFront = false;
  // `.all(requireAuth)` without a handler is middleware for every method, like `.use()`.
  for (const reg of regs) {
    if (
      reg.kind === 'method' &&
      reg.methods[0] === 'ALL' &&
      reg.args.length > 0 &&
      reg.args.every((arg) => registrationGuards(ctx, rel, file, arg))
    ) {
      reg.kind = 'use';
      reg.methods = [];
    }
  }
  const ownGuard: boolean[] = [];
  regs.forEach((reg, i) => {
    guardedBefore[i] = upFront;
    ownGuard[i] = false;
    if (reg.kind === 'use') {
      if (reg.args.some((arg) => registrationGuards(ctx, rel, file, arg))) upFront = true;
    } else {
      ownGuard[i] = reg.args.some((arg) => registrationGuards(ctx, rel, file, arg));
    }
  });
  const isAuthed = (i: number): boolean => Boolean(guardedBefore[i] || ownGuard[i]);
  const authedMethods = [
    ...new Set(regs.flatMap((reg, i) => (reg.kind === 'method' && isAuthed(i) ? reg.methods : []))),
  ];
  if (authedMethods.length === 0) return findings;

  regs.forEach((reg, i) => {
    if (reg.kind !== 'method' || isAuthed(i)) return;
    const unsafe = reg.methods.filter((m) => m === 'ALL' || UNSAFE_METHODS.has(m));
    if (unsafe.length === 0) return;
    for (const handler of inlineHandlers(file, reg)) {
      const mutation = findMutation(handler);
      if (!mutation) continue;
      // An early 401 / 403 inside the handler counts when it runs before the write.
      if (branchGuards(ctx, rel, handler, mutation.node.start ?? 0)) continue;
      const label = unsafe.includes('ALL') ? 'all-method' : unsafe.join('/');
      findings.push({
        file: rel,
        line: lineOf(reg.node),
        column: columnOf(reg.node),
        message: `API route \`${route}\` checks the session for ${authedMethods.map((m) => (m === 'ALL' ? 'every method' : m)).join(', ')} but its ${label} handler writes data with ${mutation.description} without any auth check`,
      });
      return;
    }
  });
  return findings;
}

export const apiMethodAuthGap: Rule = {
  id: 'NA014',
  name: 'api-method-auth-gap',
  title: 'API route checks auth for some HTTP methods but not others',
  severity: 'high',
  description:
    'A Pages Router API route dispatches on `req.method` and authenticates some methods, but a POST, PUT, PATCH or DELETE branch writes data without checking the session. The route looks protected because its GET branch is, yet the write is open to anyone who sends the other method.',
  fix: 'Authenticate once at the top of the handler, before branching on `req.method` (or wrap the handler in your auth helper), so that every method is covered by the same check.',
  run(ctx) {
    const findings: RawFinding[] = [];
    for (const dir of pagesDirs(ctx.files)) {
      for (const rel of ctx.sourceFiles) {
        if (!rel.startsWith(`${dir}/api/`)) continue;
        if (rel.split('/').some((segment) => segment.startsWith('_'))) continue;
        const route = pagesRoutePath(rel);
        if (!route || PUBLIC_ROUTE.test(route)) continue;
        const text = ctx.readText(rel);
        if (!text || !(/\bmethod\b/.test(text) || text.includes('next-connect'))) continue;
        const file = ctx.parse(rel);
        if (!file) continue;
        const endpoint = pagesApiEndpoint(file, route);
        if (!endpoint) continue;
        if (wrapperChecksAuth(ctx, rel, file, endpoint.node)) continue;

        if (importsNextConnect(file)) {
          const regs = routerRegistrations(file, endpoint.node);
          if (regs) {
            findings.push(...nextConnectFindings(ctx, rel, file, route, regs));
            continue;
          }
        }

        const handler = handlerNode(file, endpoint.node);
        const branches = methodBranches(handler);
        if (branches.length < 2) continue;

        // Auth that runs before (or outside) the method branches covers every method.
        const bodies = new Set<Node>(branches.map((b) => b.body));
        const firstBranchStart = Math.min(...branches.map((b) => b.reportNode.start ?? 0));
        let guardedUpFront = false;
        walk(handler, (node) => {
          if (guardedUpFront || bodies.has(node)) return false;
          if ((node.start ?? 0) >= firstBranchStart) return false;
          // `switch` cases are synthetic blocks; skip the cases themselves.
          if (node.type === 'SwitchCase') return false;
          if (!isCall(node)) return undefined;
          // A call that wraps a branch (`withLogging(async (req, res) => ...)`) is not a guard itself.
          const wraps = branches.some(
            (b) => (node.start ?? 0) <= (b.body.start ?? 0) && (node.end ?? 0) >= (b.body.end ?? 0),
          );
          if (wraps) return undefined;
          if (ctx.checksAuth(rel, node)) guardedUpFront = true;
          return undefined;
        });
        if (guardedUpFront) continue;

        const authed = branches.filter((b) => branchGuards(ctx, rel, b.body));
        if (authed.length === 0) continue;
        const authedMethods = [...new Set(authed.flatMap((b) => b.methods))];

        for (const branch of branches) {
          if (authed.includes(branch)) continue;
          const unsafe = branch.methods.filter((m) => UNSAFE_METHODS.has(m));
          if (unsafe.length === 0) continue;
          const mutation = findMutation(branch.body);
          if (!mutation) continue;
          if (branchGuards(ctx, rel, branch.body, mutation.node.start ?? 0)) continue;
          findings.push({
            file: rel,
            line: lineOf(branch.reportNode),
            column: columnOf(branch.reportNode),
            message: `API route \`${route}\` checks the session for ${authedMethods.join(', ')} but its ${unsafe.join('/')} branch writes data with ${mutation.description} without any auth check`,
          });
        }
      }
    }
    return findings;
  },
};

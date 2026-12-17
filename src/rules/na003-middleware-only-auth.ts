import {
  calleeName,
  columnOf,
  dottedName,
  isCall,
  isFunction,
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
import {
  appDirs,
  appRoutePath,
  pagesDirs,
  pagesRoutePath,
  type ProjectContext,
} from '../project.js';
import type { RawFinding, Rule } from '../types.js';
import { findMutation, findServerActions } from './server-actions.js';

const HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD'];

/** Packages whose middleware export performs authentication. */
const AUTH_PACKAGES =
  /^(next-auth|@auth\/|@clerk\/|@auth0\/|@kinde-oss\/|@supabase\/|better-auth|iron-session|lucia|@workos-inc\/|@stackframe\/|@descope\/|@logto\/)/;

const AUTH_COOKIE = /session|token|auth|jwt|sid|access/i;
const PROTECTED_NAME = /protect|private|secure|admin|dashboard|member|restricted/i;
const PUBLIC_NAME = /public|ignored|exclude|open|anon|unprotected|guest/i;
/** Prefixes that are never treated as "protected" when inferred from `startsWith` checks. */
const NEVER_PROTECTED =
  /^\/(_next|static|assets|images|favicon|api\/auth|auth|login|log-in|signin|sign-in|signup|sign-up|register|public|robots|sitemap)(\/|\.|$)/;
/** Route paths that are public by nature (auth library endpoints, health checks). */
const PUBLIC_ROUTES = /^\/api\/(auth|health|healthz|ping)(\/|$)/;

export interface MiddlewareAnalysis {
  file: string;
  enforcesAuth: boolean;
  /** Is a URL path covered by the middleware's auth? */
  covers(route: string): boolean;
}

/** Literal URL prefix of a matcher / route pattern: `/dashboard/:path*` → `/dashboard`. */
export function patternPrefix(pattern: string): string {
  const cut = pattern.search(/[:(*[\\?]/);
  const literal = cut === -1 ? pattern : pattern.slice(0, cut);
  return literal.replace(/\/+$/, '');
}

function prefixMatches(prefix: string, route: string): boolean {
  if (prefix === '') return true;
  return route === prefix || route.startsWith(`${prefix}/`);
}

/** Build a matcher for a Next.js `config.matcher` value (string patterns only). */
export function matcherCovers(patterns: string[]): (route: string) => boolean {
  if (patterns.length === 0) return () => true;
  const tests = patterns.map((pattern) => {
    const lookahead = /\(\?!([^)]*)\)/.exec(pattern);
    if (lookahead) {
      const excluded = (lookahead[1] ?? '')
        .split('|')
        .map((p) => p.replace(/\\\//g, '/').replace(/^\^?\/?/, ''))
        .filter((p) => p !== '' && !/[\\$*]/.test(p))
        .map((p) => `/${p}`.replace(/\/+$/, ''));
      // Same semantics as the regex: `(?!api)` also excludes `/apiary`.
      return (route: string) => !excluded.some((ex) => route.startsWith(ex));
    }
    const prefix = patternPrefix(pattern);
    return (route: string) => prefixMatches(prefix, route);
  });
  return (route) => tests.some((t) => t(route));
}

function collectStrings(node: Node | undefined | null): string[] {
  if (!node) return [];
  const out: string[] = [];
  walk(node, (child) => {
    const value = stringValue(child);
    if (value !== null) out.push(value);
  });
  return out;
}

function readMatcher(file: ParsedFile): string[] {
  for (const stmt of file.ast.program.body) {
    if (stmt.type !== 'ExportNamedDeclaration' || stmt.declaration?.type !== 'VariableDeclaration')
      continue;
    for (const d of stmt.declaration.declarations) {
      if (d.id.type !== 'Identifier' || d.id.name !== 'config' || !d.init) continue;
      const init = unwrap(d.init);
      if (init.type !== 'ObjectExpression') continue;
      for (const prop of init.properties) {
        if (prop.type === 'ObjectProperty' && keyName(prop.key, prop.computed) === 'matcher') {
          const value = unwrap(prop.value);
          if (
            value.type === 'ObjectExpression' ||
            value.type === 'ArrayExpression' ||
            stringValue(value) !== null
          ) {
            // Strings directly in the array, or `source` fields of matcher objects.
            const strings: string[] = [];
            walk(value, (child) => {
              if (
                child.type === 'ObjectProperty' &&
                keyName(child.key, child.computed) !== 'source'
              )
                return false;
              const s = stringValue(child);
              if (s !== null && s.startsWith('/')) strings.push(s);
              return undefined;
            });
            return strings;
          }
        }
      }
    }
  }
  return [];
}

function middlewareEnforcesAuth(ctx: ProjectContext, file: ParsedFile): boolean {
  const program = file.ast.program;
  // export { auth as middleware } from '@/auth'; export { default } from 'next-auth/middleware'
  for (const stmt of program.body) {
    if (stmt.type === 'ExportNamedDeclaration' || stmt.type === 'ExportAllDeclaration') {
      const source = stmt.source?.value;
      if (source && AUTH_PACKAGES.test(source)) return true;
      if (stmt.type === 'ExportNamedDeclaration') {
        for (const spec of stmt.specifiers) {
          if (spec.type === 'ExportSpecifier' && ctx.isAuthName(spec.local.name)) return true;
        }
      }
    }
    if (stmt.type === 'ExportDefaultDeclaration' && stmt.declaration.type === 'Identifier') {
      if (ctx.isAuthName(stmt.declaration.name)) return true;
    }
  }
  if (ctx.checksAuth(file.rel, program)) return true;

  // Hand-rolled: reads an auth-looking cookie and redirects / rejects.
  let readsAuthCookie = false;
  let rejects = false;
  walk(program, (node) => {
    if (isCall(node)) {
      const name = calleeName(node);
      const full = dottedName(node.callee) ?? '';
      if (
        name === 'get' &&
        /cookies/.test(full) &&
        AUTH_COOKIE.test(stringValue(node.arguments[0]) ?? '')
      ) {
        readsAuthCookie = true;
      }
      if ((name === 'redirect' || name === 'rewrite') && /Response/.test(full)) rejects = true;
    }
    if (node.type === 'NumericLiteral' && (node.value === 401 || node.value === 403))
      rejects = true;
  });
  return readsAuthCookie && rejects;
}

/** Protected / public route patterns declared inside the middleware. */
function declaredRoutePatterns(file: ParsedFile): {
  protectedPatterns: string[];
  publicPatterns: string[];
} {
  const protectedPatterns: string[] = [];
  const publicPatterns: string[] = [];
  const routeStrings = (node: Node): string[] =>
    collectStrings(node).filter((s) => s.startsWith('/'));

  walk(file.ast.program, (node) => {
    // const protectedRoutes = ['/dashboard'];  const isPublicRoute = createRouteMatcher(['/'])
    if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier' && node.init) {
      const init = unwrap(node.init);
      const isList =
        init.type === 'ArrayExpression' ||
        (isCall(init) && calleeName(init) === 'createRouteMatcher') ||
        (init.type === 'NewExpression' && dottedName(init.callee) === 'Set');
      if (!isList) return undefined;
      const name = node.id.name;
      if (PUBLIC_NAME.test(name)) publicPatterns.push(...routeStrings(init));
      else if (PROTECTED_NAME.test(name)) protectedPatterns.push(...routeStrings(init));
    }
    return undefined;
  });

  if (protectedPatterns.length === 0) {
    // Fall back to `pathname.startsWith('/admin')` style checks.
    walk(file.ast.program, (node) => {
      if (isCall(node) && calleeName(node) === 'startsWith') {
        const value = stringValue(node.arguments[0]);
        if (value && value.length > 1 && value.startsWith('/') && !NEVER_PROTECTED.test(value)) {
          protectedPatterns.push(value);
        }
      }
    });
  }
  return { protectedPatterns, publicPatterns };
}

export function analyzeMiddleware(ctx: ProjectContext): MiddlewareAnalysis | null {
  const rel = ctx.middlewareFile;
  if (!rel) return null;
  const file = ctx.parse(rel);
  if (!file) return null;
  const enforcesAuth = middlewareEnforcesAuth(ctx, file);
  const inMatcher = matcherCovers(readMatcher(file));
  const { protectedPatterns, publicPatterns } = declaredRoutePatterns(file);
  const protectedPrefixes = protectedPatterns.map(patternPrefix);
  const publicPrefixes = publicPatterns.map(patternPrefix).filter((p) => p !== '');
  const isPublicExact = new Set(publicPatterns.filter((p) => patternPrefix(p) === '' || p === '/'));

  return {
    file: rel,
    enforcesAuth,
    covers(route: string) {
      if (route.startsWith('/_next')) return false;
      if (!inMatcher(route)) return false;
      if (isPublicExact.has(route)) return false;
      if (publicPrefixes.some((p) => prefixMatches(p, route))) return false;
      if (protectedPrefixes.length > 0)
        return protectedPrefixes.some((p) => prefixMatches(p, route));
      return true;
    },
  };
}

export interface Endpoint {
  label: string;
  node: Node;
  reportNode: Node;
}

export function routeHandlerEndpoints(file: ParsedFile, route: string): Endpoint[] {
  const endpoints: Endpoint[] = [];
  const bindings = topLevelBindings(file.ast);
  for (const stmt of file.ast.program.body) {
    if (stmt.type !== 'ExportNamedDeclaration') continue;
    const decl = stmt.declaration;
    if (decl?.type === 'FunctionDeclaration' && decl.id && HTTP_METHODS.includes(decl.id.name)) {
      endpoints.push({ label: `${decl.id.name} ${route}`, node: decl, reportNode: decl });
    } else if (decl?.type === 'VariableDeclaration') {
      for (const d of decl.declarations) {
        if (d.id.type === 'Identifier' && HTTP_METHODS.includes(d.id.name) && d.init) {
          endpoints.push({ label: `${d.id.name} ${route}`, node: d.init, reportNode: d });
        }
      }
    } else if (!stmt.source) {
      for (const spec of stmt.specifiers) {
        if (spec.type !== 'ExportSpecifier') continue;
        const exported =
          spec.exported.type === 'Identifier' ? spec.exported.name : spec.exported.value;
        const local = bindings.get(spec.local.name);
        if (HTTP_METHODS.includes(exported) && local) {
          endpoints.push({ label: `${exported} ${route}`, node: local, reportNode: spec });
        }
      }
    }
  }
  return endpoints;
}

export function pagesApiEndpoint(file: ParsedFile, route: string): Endpoint | null {
  const bindings = topLevelBindings(file.ast);
  for (const stmt of file.ast.program.body) {
    if (stmt.type !== 'ExportDefaultDeclaration') continue;
    const decl = stmt.declaration;
    let node: Node = decl;
    if (decl.type === 'Identifier') node = bindings.get(decl.name) ?? decl;
    return { label: route, node, reportNode: stmt };
  }
  return null;
}

/** Auth check that also follows identifiers passed to wrappers: `export default withX(handler)`. */
function endpointChecksAuth(
  ctx: ProjectContext,
  rel: string,
  file: ParsedFile,
  node: Node,
): boolean {
  if (ctx.checksAuth(rel, node)) return true;
  const target = unwrap(node);
  if (isCall(target)) {
    const bindings = topLevelBindings(file.ast);
    return target.arguments.some((arg) => {
      if (arg.type !== 'Identifier') return false;
      const bound = bindings.get(arg.name);
      return bound ? ctx.checksAuth(rel, bound) : false;
    });
  }
  return false;
}

export const middlewareOnlyAuth: Rule = {
  id: 'NA003',
  name: 'middleware-only-auth',
  title: 'Auth enforced only in middleware',
  severity: 'high',
  description:
    'The project authenticates requests in middleware.ts / proxy.ts, but route handlers or server actions under the protected paths never verify the session themselves. Middleware is a single point of failure: CVE-2025-29927 let attackers skip it entirely with one header, and matcher mistakes or newly added routes silently drop protection.',
  fix: 'Re-check the session inside the handler/action (defense in depth), ideally through a shared data-access-layer helper such as `verifySession()`. Keep middleware for redirects only, and upgrade Next.js to a patched version.',
  run(ctx) {
    const middleware = analyzeMiddleware(ctx);
    if (!middleware?.enforcesAuth) return [];
    const findings: RawFinding[] = [];
    const isPublicAction = wildcardMatcher(ctx.config.publicActions);
    const mw = middleware.file;

    const report = (rel: string, endpoint: Endpoint, what: string): void => {
      findings.push({
        file: rel,
        line: lineOf(endpoint.reportNode),
        column: columnOf(endpoint.reportNode),
        message: `${what} is protected only by ${mw} and never checks the session itself (middleware bypass, e.g. CVE-2025-29927, exposes it)`,
      });
    };

    for (const dir of appDirs(ctx.files)) {
      for (const rel of ctx.sourceFiles.filter((f) => f.startsWith(`${dir}/`))) {
        const route = appRoutePath(rel);
        if (!route || PUBLIC_ROUTES.test(route) || !middleware.covers(route)) continue;
        const base = rel.slice(rel.lastIndexOf('/') + 1);

        if (/^route\.[cm]?[jt]sx?$/.test(base)) {
          const file = ctx.parse(rel);
          if (!file) continue;
          for (const endpoint of routeHandlerEndpoints(file, route)) {
            if (!endpointChecksAuth(ctx, rel, file, endpoint.node)) {
              report(rel, endpoint, `Route handler \`${endpoint.label}\``);
            }
          }
          continue;
        }

        const text = ctx.readText(rel);
        if (!text?.includes('use server')) continue;
        const file = ctx.parse(rel);
        if (!file) continue;
        for (const action of findServerActions(file)) {
          // Mutating actions without auth are reported by NA001 regardless of middleware.
          if (isPublicAction(action.name) || findMutation(action.node)) continue;
          if (!isFunction(action.node) && !isCall(action.node)) continue;
          if (ctx.checksAuth(rel, action.node)) continue;
          findings.push({
            file: rel,
            line: lineOf(action.reportNode),
            column: columnOf(action.reportNode),
            severity: 'medium',
            message: `Server action \`${action.name}\` under ${route} is protected only by ${mw} and never checks the session itself — server actions can be invoked directly`,
          });
        }
      }
    }

    for (const dir of pagesDirs(ctx.files)) {
      for (const rel of ctx.sourceFiles.filter((f) => f.startsWith(`${dir}/api/`))) {
        const route = pagesRoutePath(rel);
        if (!route || PUBLIC_ROUTES.test(route) || !middleware.covers(route)) continue;
        if (rel.split('/').some((segment) => segment.startsWith('_'))) continue;
        const file = ctx.parse(rel);
        if (!file) continue;
        const endpoint = pagesApiEndpoint(file, route);
        if (endpoint && !endpointChecksAuth(ctx, rel, file, endpoint.node)) {
          report(rel, endpoint, `API route \`${endpoint.label}\``);
        }
      }
    }
    return findings;
  },
};

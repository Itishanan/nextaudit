import {
  calleeName,
  columnOf,
  dottedName,
  isCall,
  lineOf,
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
import { pagesApiEndpoint, routeHandlerEndpoints } from './na003-middleware-only-auth.js';
import { findServerActions } from './server-actions.js';

/** Packages that provide rate limiting. */
const RATE_LIMIT_PACKAGES =
  /^(@upstash\/ratelimit|rate-limiter-flexible|express-rate-limit|next-rate-limit|limiter|@arcjet\/[\w-]+|arcjet|@unkey\/ratelimit|@vercel\/firewall|bottleneck|p-throttle|hono-rate-limiter)(\/|$)/;

/** Callee names that read as a rate limiter (`ratelimit.limit`, `checkRateLimit`, `limiter.check`, …). */
const RATE_LIMIT_NAME = /rate[-_.]?limit|throttl|limiter|arcjet|^aj\.|^aj$/i;

/** Credential-taking endpoint names, compared lowercase with `-` / `_` removed. */
const AUTH_WORDS = [
  'login',
  'logon',
  'signin',
  'signup',
  'register',
  'forgot',
  'forgotpassword',
  'resetpassword',
  'passwordreset',
  'requestpasswordreset',
  'requestreset',
  'sendresetemail',
  'sendpasswordreset',
  'magiclink',
  'sendmagiclink',
  'otp',
  'sendotp',
  'verifyotp',
  'mfa',
  '2fa',
  'authenticate',
  'resendverification',
  'sendverification',
];
// Deliberately absent: `verify-code`, `send-code`, `create-account`, `registration`: too often coupons,
// invites or ledgers rather than credentials.

const normalize = (name: string): string => name.toLowerCase().replace(/[-_]/g, '');

/** Route path segments such as `/api/auth/login` or `/forgot-password`. */
function isAuthRoute(route: string): boolean {
  return route
    .split('/')
    .filter((segment) => segment !== '' && !segment.startsWith('['))
    .some((segment) => AUTH_WORDS.includes(normalize(segment)));
}

const ACTION_PREFIX = '(?:handle|do|on|submit|perform|server)?';
const ACTION_SUFFIX =
  '(?:action|user|form|email|password|credentials|account|handler|submit|withpassword|withemail|withcredentials|withmagiclink|withotp)?';
const ACTION_NAME = new RegExp(
  // `forgot` is a valid route segment (`/forgot`) but too vague as an action name.
  `^${ACTION_PREFIX}(?:${[...AUTH_WORDS, 'signinwith', 'loginwith', 'credentialslogin']
    .filter((w) => w !== 'forgot')
    .join('|')})${ACTION_SUFFIX}$`,
);

/** `login`, `signUpAction`, `requestPasswordReset`, … */
export function isAuthActionName(name: string): boolean {
  return ACTION_NAME.test(normalize(name));
}

interface RateLimitCheck {
  /** Does `node` (a handler, wrapper call or whole file) enforce a rate limit? */
  covers(rel: string, node: Node): boolean;
}

function importedName(spec: { type: string; imported?: unknown }): string {
  if (spec.type === 'ImportNamespaceSpecifier') return '*';
  if (spec.type !== 'ImportSpecifier') return 'default';
  const imported = spec.imported as { type: string; name?: string; value?: string };
  return (imported.type === 'Identifier' ? imported.name : imported.value) ?? 'default';
}

function createRateLimitCheck(ctx: ProjectContext): RateLimitCheck {
  const isConfigured = wildcardMatcher(ctx.config.rateLimitFunctions);

  /** Per file: local names that are rate limiters (package imports and `new Ratelimit()` bindings). */
  const limiterCache = new Map<string, Set<string>>();
  const limitersOf = (rel: string, file: ParsedFile): Set<string> => {
    const cached = limiterCache.get(rel);
    if (cached) return cached;
    const names = new Set<string>();
    limiterCache.set(rel, names);
    for (const stmt of file.ast.program.body) {
      if (stmt.type === 'ImportDeclaration' && RATE_LIMIT_PACKAGES.test(stmt.source.value)) {
        for (const spec of stmt.specifiers) names.add(spec.local.name);
      }
    }
    // `const rl = new Ratelimit(...)` / `const limiter = rateLimit({...})` / `const rl = createLimiter()`.
    for (const [name, init] of topLevelBindings(file.ast)) {
      const value = unwrap(init);
      const ctor =
        value.type === 'NewExpression' || isCall(value) ? dottedName(value.callee) : null;
      if (ctor && (names.has(ctor.split('.')[0] ?? '') || RATE_LIMIT_NAME.test(ctor))) {
        names.add(name);
      }
    }
    return names;
  };

  const seen = new Set<string>();

  const covers = (rel: string, node: Node, depth: number): boolean => {
    const file = ctx.parse(rel);
    if (!file) return false;
    const limiters = limitersOf(rel, file);
    const bindings = topLevelBindings(file.ast);
    const imports = new Map<string, { target: string | null; name: string }>();
    for (const stmt of file.ast.program.body) {
      if (stmt.type !== 'ImportDeclaration') continue;
      const target = ctx.resolveImport(rel, stmt.source.value);
      for (const spec of stmt.specifiers) {
        imports.set(spec.local.name, { target, name: importedName(spec) });
      }
    }

    const followIdentifier = (name: string, member: string | null): boolean => {
      if (depth >= 3) return false;
      const key = `${rel}#${name}.${member ?? ''}`;
      if (seen.has(key)) return false;
      seen.add(key);
      const local = bindings.get(name);
      if (local) return local !== node && covers(rel, local, depth + 1);
      const imported = imports.get(name);
      if (!imported?.target) return false;
      const targetFile = ctx.parse(imported.target);
      if (!targetFile) return false;
      const targetBindings = topLevelBindings(targetFile.ast);
      let bound: Node | undefined;
      if (imported.name === 'default') {
        for (const stmt of targetFile.ast.program.body) {
          if (stmt.type !== 'ExportDefaultDeclaration') continue;
          const decl = stmt.declaration;
          bound = decl.type === 'Identifier' ? targetBindings.get(decl.name) : decl;
        }
      } else if (imported.name === '*') {
        bound = member ? targetBindings.get(member) : undefined;
      } else {
        bound = targetBindings.get(imported.name);
      }
      return bound ? covers(imported.target, bound, depth + 1) : false;
    };

    let found = false;
    walk(node, (child) => {
      if (found) return false;
      if (child.type === 'NewExpression') {
        // `new Ratelimit(...)`, `new RateLimiterMemory(...)` bound in an imported module.
        const ctor = dottedName(child.callee) ?? '';
        if (RATE_LIMIT_NAME.test(ctor) || limiters.has(ctor.split('.')[0] ?? '')) {
          found = true;
          return false;
        }
        return undefined;
      }
      if (!isCall(child)) return undefined;
      const name = calleeName(child);
      const full = dottedName(child.callee) ?? name ?? '';
      const root = full.split('.')[0] ?? '';
      if (
        (name && (isConfigured(name) || RATE_LIMIT_NAME.test(name))) ||
        isConfigured(full) ||
        RATE_LIMIT_NAME.test(full) ||
        limiters.has(root)
      ) {
        found = true;
        return false;
      }
      // Helpers: `await enforce(ip)` and wrappers such as `withX(handler)`.
      // Also `limiters.login.limit(ip)` and `guards.check()` on imported objects / namespaces.
      const [head, second] = full.split('.');
      if (head && followIdentifier(head, second ?? null)) found = true;
      for (const arg of child.arguments) {
        if (!found && arg.type === 'Identifier' && followIdentifier(arg.name, null)) found = true;
      }
      return found ? false : undefined;
    });
    return found;
  };

  return {
    covers: (rel, node) => {
      seen.clear();
      return covers(rel, node, 0);
    },
  };
}

/** A function, or a wrapper call that receives a function (`withX(async () => …)`). */
function isHandlerLike(node: Node): boolean {
  const value = unwrap(node);
  if (
    value.type === 'FunctionDeclaration' ||
    value.type === 'FunctionExpression' ||
    value.type === 'ArrowFunctionExpression'
  ) {
    return true;
  }
  return (
    isCall(value) &&
    value.arguments.some((arg) => {
      const a = unwrap(arg);
      return (
        a.type === 'FunctionExpression' ||
        a.type === 'ArrowFunctionExpression' ||
        a.type === 'Identifier'
      );
    })
  );
}

export const authRouteRateLimit: Rule = {
  id: 'NA011',
  name: 'auth-route-rate-limit',
  title: 'Login / signup / password-reset endpoint without rate limiting',
  severity: 'medium',
  description:
    'Endpoints that accept credentials, one-time codes or reset requests can be hammered for credential stuffing, password guessing, OTP brute force and email bombing. Next.js does not rate limit anything by default, and server actions are public POST endpoints.',
  fix: 'Limit attempts per IP and per account before doing any work, e.g. `const { success } = await ratelimit.limit(ip); if (!success) return { error: "Too many attempts" }` with @upstash/ratelimit, Arcjet or rate-limiter-flexible. Add custom helper names to `rateLimitFunctions`.',
  run(ctx) {
    const findings: RawFinding[] = [];
    const limiter = createRateLimitCheck(ctx);

    // A rate limiter in middleware.ts / proxy.ts is assumed to cover every route.
    const middleware = ctx.middlewareFile;
    const middlewareFile = middleware ? ctx.parse(middleware) : null;
    if (middleware && middlewareFile && limiter.covers(middleware, middlewareFile.ast.program)) {
      return findings;
    }

    for (const dir of appDirs(ctx.files)) {
      for (const rel of ctx.sourceFiles.filter((f) => f.startsWith(`${dir}/`))) {
        const base = rel.slice(rel.lastIndexOf('/') + 1);
        const route = appRoutePath(rel);
        if (route && /^route\.[cm]?[jt]sx?$/.test(base) && isAuthRoute(route)) {
          const file = ctx.parse(rel);
          if (!file) continue;
          for (const endpoint of routeHandlerEndpoints(file, route)) {
            if (!/^(POST|PUT|PATCH) /.test(endpoint.label)) continue;
            if (!isHandlerLike(endpoint.node) || limiter.covers(rel, endpoint.node)) continue;
            findings.push({
              file: rel,
              line: lineOf(endpoint.reportNode),
              column: columnOf(endpoint.reportNode),
              message: `Route handler \`${endpoint.label}\` accepts credentials but has no rate limiting; attackers can brute-force it`,
            });
          }
        }
      }
    }

    for (const dir of pagesDirs(ctx.files)) {
      for (const rel of ctx.sourceFiles.filter((f) => f.startsWith(`${dir}/api/`))) {
        const route = pagesRoutePath(rel);
        if (!route || !isAuthRoute(route)) continue;
        if (rel.split('/').some((segment) => segment.startsWith('_'))) continue;
        const file = ctx.parse(rel);
        const endpoint = file ? pagesApiEndpoint(file, route) : null;
        if (!endpoint || !isHandlerLike(endpoint.node) || limiter.covers(rel, endpoint.node)) {
          continue;
        }
        findings.push({
          file: rel,
          line: lineOf(endpoint.reportNode),
          column: columnOf(endpoint.reportNode),
          message: `API route \`${route}\` accepts credentials but has no rate limiting; attackers can brute-force it`,
        });
      }
    }

    for (const rel of ctx.sourceFiles) {
      const text = ctx.readText(rel);
      if (!text || !text.includes('use server')) continue;
      const file = ctx.parse(rel);
      if (!file) continue;
      for (const action of findServerActions(file)) {
        if (!isAuthActionName(action.name)) continue;
        if (!isHandlerLike(action.node) || limiter.covers(rel, action.node)) continue;
        findings.push({
          file: rel,
          line: lineOf(action.reportNode),
          column: columnOf(action.reportNode),
          message: `Server action \`${action.name}\` accepts credentials but has no rate limiting; it is a public endpoint that can be brute-forced`,
        });
      }
    }
    return findings;
  },
};

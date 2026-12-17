import { describe, expect, it } from 'vitest';
import { audit } from '../../src/audit.js';
import { isAuthActionName } from '../../src/rules/na011-auth-route-rate-limit.js';
import { findingsFor, fixture } from '../helpers.js';

const RULE = 'NA011';
const PKG = JSON.stringify({ dependencies: { next: '15.5.29' } });
const check = (files: Record<string, string>, config = {}) =>
  findingsFor(RULE, { 'package.json': PKG, ...files }, config);

const LIMITED = `
import { Ratelimit } from '@upstash/ratelimit';
const ratelimit = new Ratelimit({ limiter: Ratelimit.slidingWindow(5, '1 m') });
`;

describe('NA011 auth-route-rate-limit', () => {
  it('flags the vulnerable fixture and not the clean one', async () => {
    const bad = await audit(fixture('vulnerable-app'));
    const found = bad.findings.filter((f) => f.ruleId === RULE);
    expect(found.map((f) => `${f.severity} ${f.file}:${f.line}`).sort()).toEqual([
      'medium app/actions.ts:32',
      'medium app/api/login/route.ts:4',
    ]);
    const good = await audit(fixture('clean-app'));
    expect(good.findings.filter((f) => f.ruleId === RULE)).toEqual([]);
  });

  describe('route handlers', () => {
    it.each([
      ['login', 'app/api/login/route.ts'],
      ['a nested auth path', 'app/api/auth/signup/route.ts'],
      ['a dashed name', 'app/api/forgot-password/route.ts'],
      ['a route group and src dir', 'src/app/(auth)/reset-password/route.ts'],
      ['otp verification', 'app/api/otp/verify-otp/route.ts'],
    ])('flags %s', async (_name, file) => {
      const found = await check({
        [file]:
          'export async function POST(req: Request) { return Response.json(await req.json()); }',
      });
      expect(found).toHaveLength(1);
      expect(found[0]?.message).toContain('Route handler `POST');
    });

    it('flags const arrow handlers and PUT/PATCH', async () => {
      const found = await check({
        'app/api/login/route.ts': 'export const POST = async (req: Request) => Response.json({});',
        'app/api/register/route.ts':
          'export const PUT = async (req: Request) => Response.json({});',
      });
      expect(found).toHaveLength(2);
    });

    it('flags wrapper calls around an inline handler', async () => {
      const found = await check({
        'app/api/login/route.ts':
          'import { withLogging } from "@/lib/log";\nexport const POST = withLogging(async (req: Request) => Response.json({}));',
      });
      expect(found).toHaveLength(1);
    });

    it('does not report GET handlers or unrelated routes', async () => {
      expect(
        await check({
          'app/api/login/route.ts': 'export async function GET() { return Response.json({}); }',
          'app/api/posts/route.ts': 'export async function POST() { return Response.json({}); }',
          'app/api/auth/[...nextauth]/route.ts':
            'import { handlers } from "@/auth";\nexport const { GET, POST } = handlers;',
          'app/api/registry/route.ts': 'export async function POST() { return Response.json({}); }',
        }),
      ).toEqual([]);
    });

    it.each([
      [
        '@upstash/ratelimit instance',
        `${LIMITED}export async function POST(req: Request) {\n  const { success } = await ratelimit.limit('ip');\n  return Response.json({ success });\n}`,
      ],
      [
        'a renamed limiter',
        `import { Ratelimit } from '@upstash/ratelimit';\nconst rl = new Ratelimit({});\nexport async function POST() {\n  await rl.limit('x');\n  return Response.json({});\n}`,
      ],
      [
        'checkRateLimit()',
        'export async function POST(req: Request) {\n  await checkRateLimit(req);\n  return Response.json({});\n}',
      ],
      [
        'rateLimit(...) middleware factory',
        'import rateLimit from "express-rate-limit";\nconst limiter = rateLimit({});\nexport async function POST(req: Request) {\n  await limiter(req);\n  return Response.json({});\n}',
      ],
      [
        'arcjet',
        'import arcjet from "@arcjet/next";\nconst aj = arcjet({});\nexport async function POST(req: Request) {\n  const d = await aj.protect(req);\n  return Response.json({ d });\n}',
      ],
      [
        'rate-limiter-flexible',
        'import { RateLimiterMemory } from "rate-limiter-flexible";\nconst opts = new RateLimiterMemory({});\nexport async function POST() {\n  await opts.consume("ip");\n  return Response.json({});\n}',
      ],
      [
        'a wrapper named after rate limiting',
        'import { withRateLimit } from "@/lib/rl";\nexport const POST = withRateLimit(async () => Response.json({}));',
      ],
      [
        'a handler passed to a limiting wrapper',
        'import { withRateLimit } from "@/lib/rl";\nasync function handler() { return Response.json({}); }\nexport const POST = withRateLimit(handler);',
      ],
    ])('accepts %s', async (_name, source) => {
      expect(await check({ 'app/api/login/route.ts': source })).toEqual([]);
    });

    it('follows local helpers that rate limit', async () => {
      expect(
        await check({
          'app/api/login/route.ts': `${LIMITED}async function guard(ip: string) { const r = await ratelimit.limit(ip); if (!r.success) throw new Error('429'); }\nexport async function POST(req: Request) {\n  await guard('x');\n  return Response.json({});\n}`,
        }),
      ).toEqual([]);
    });

    it('follows imported helpers that rate limit', async () => {
      expect(
        await check({
          'lib/guard.ts': `${LIMITED}export async function enforce(ip: string) { return ratelimit.limit(ip); }`,
          'app/api/login/route.ts':
            'import { enforce } from "../../../lib/guard";\nexport async function POST() {\n  await enforce("ip");\n  return Response.json({});\n}',
        }),
      ).toEqual([]);
    });

    it.each([
      [
        'an imported limiter instance',
        'export const authLimit = new Ratelimit({});',
        'import { authLimit } from "../../../lib/guard";\nexport async function POST() {\n  await authLimit.limit("ip");\n  return Response.json({});\n}',
      ],
      [
        'an aliased imported limiter',
        'import { RateLimiterMemory } from "rate-limiter-flexible";\nexport const strict = new RateLimiterMemory({});',
        'import { strict as s } from "../../../lib/guard";\nexport async function POST() {\n  await s.consume("ip");\n  return Response.json({});\n}',
      ],
      [
        'a default-imported helper',
        'export default async function guard() { return ratelimitCheck(); }',
        'import guard from "../../../lib/guard";\nexport async function POST() {\n  await guard();\n  return Response.json({});\n}',
      ],
      [
        'a default-imported limiter',
        'import { Ratelimit } from "@upstash/ratelimit";\nconst rl = new Ratelimit({});\nexport default rl;',
        'import rl from "../../../lib/guard";\nexport async function POST() {\n  await rl.limit("ip");\n  return Response.json({});\n}',
      ],
      [
        'a namespace-imported helper',
        'export async function guard() { return ratelimitCheck(); }',
        'import * as g from "../../../lib/guard";\nexport async function POST() {\n  await g.guard();\n  return Response.json({});\n}',
      ],
      [
        'a helper on an imported object',
        'export const guards = { check: () => ratelimitCheck() };',
        'import { guards } from "../../../lib/guard";\nexport async function POST() {\n  await guards.check();\n  return Response.json({});\n}',
      ],
    ])('follows %s', async (_name, helper, route) => {
      expect(await check({ 'lib/guard.ts': helper, 'app/api/login/route.ts': route })).toEqual([]);
    });

    it('understands `export { handler as POST }`', async () => {
      const files = (body: string) => ({
        'app/api/login/route.ts': `async function handler() {\n${body}\n  return Response.json({});\n}\nexport { handler as POST };`,
      });
      expect(await check(files(''))).toHaveLength(1);
      expect(await check(files('  await checkRateLimit();'))).toEqual([]);
    });

    it('still reports when an imported helper does not rate limit', async () => {
      const found = await check({
        'lib/guard.ts': 'export async function enforce(ip: string) { return ip; }',
        'app/api/login/route.ts':
          'import { enforce } from "../../../lib/guard";\nexport async function POST() {\n  await enforce("ip");\n  return Response.json({});\n}',
      });
      expect(found).toHaveLength(1);
    });

    it('does not accept a limiter that is only imported, never called', async () => {
      const found = await check({
        'app/api/login/route.ts': `${LIMITED}export async function POST() { return Response.json({}); }`,
      });
      expect(found).toHaveLength(1);
    });
  });

  describe('server actions', () => {
    it.each([
      'login',
      'signIn',
      'signUp',
      'signupAction',
      'registerUser',
      'forgotPassword',
      'requestPasswordReset',
      'resetPassword',
      'sendMagicLink',
      'verifyOtp',
      'handleLogin',
      'signInWithEmail',
      'authenticate',
      'login_action',
    ])('flags `%s` in a use server file', async (name) => {
      const found = await check({
        'app/actions.ts': `'use server';\nexport async function ${name}(formData: FormData) { return formData; }`,
      });
      expect(found).toHaveLength(1);
      expect(found[0]?.message).toContain(`Server action \`${name}\``);
    });

    it.each([
      'logout',
      'signOut',
      'registerForEvent',
      'listUsers',
      'signInWithGoogle',
      'loginHistory',
      'resetFilters',
      'updateProfile',
    ])('ignores `%s`', async (name) => {
      expect(
        await check({
          'app/actions.ts': `'use server';\nexport async function ${name}() { return 1; }`,
        }),
      ).toEqual([]);
    });

    it('flags const exports, export lists and inline actions', async () => {
      const found = await check({
        'app/a.ts': "'use server';\nexport const login = async (fd: FormData) => fd;",
        'app/b.ts':
          "'use server';\nasync function signUp(fd: FormData) { return fd; }\nexport { signUp };",
        'app/c.tsx':
          'export default function Page() {\n  async function login(fd: FormData) {\n    "use server";\n    return fd;\n  }\n  return <form action={login} />;\n}',
      });
      expect(found.map((f) => f.file).sort()).toEqual(['app/a.ts', 'app/b.ts', 'app/c.tsx']);
    });

    it('does not report files without the use server directive', async () => {
      expect(await check({ 'lib/auth.ts': 'export async function login() { return 1; }' })).toEqual(
        [],
      );
    });

    it('accepts a rate limit call inside the action', async () => {
      expect(
        await check({
          'app/actions.ts': `'use server';\n${LIMITED}export async function login(fd: FormData) {\n  const { success } = await ratelimit.limit(String(fd.get('email')));\n  if (!success) return { error: 'slow down' };\n  return {};\n}`,
        }),
      ).toEqual([]);
    });

    it('only credits the action that actually limits', async () => {
      const found = await check({
        'app/actions.ts': `'use server';\n${LIMITED}export async function login() {\n  await ratelimit.limit('x');\n}\nexport async function signUp() {\n  return 1;\n}`,
      });
      expect(found.map((f) => f.message)).toEqual([expect.stringContaining('`signUp`')]);
    });
  });

  describe('pages router', () => {
    it('flags API routes and accepts limited ones', async () => {
      const found = await check({
        'pages/api/login.ts': 'export default function handler(req, res) { res.json({}); }',
        'pages/api/signup.ts': `${LIMITED}export default async function handler(req, res) {\n  await ratelimit.limit(req.socket.remoteAddress);\n  res.json({});\n}`,
        'pages/api/posts.ts': 'export default function handler(req, res) { res.json({}); }',
      });
      expect(found.map((f) => f.file)).toEqual(['pages/api/login.ts']);
    });

    it('flags anonymous default exports and wrapped handlers, accepts limiting wrappers', async () => {
      const found = await check({
        'pages/api/login.ts': 'export default async (req, res) => res.json({});',
        'pages/api/signup.ts':
          'import { withSentry } from "@/lib/s";\nexport default withSentry(async (req, res) => res.json({}));',
        'pages/api/register.ts':
          'import { withRateLimit } from "@/lib/s";\nexport default withRateLimit(async (req, res) => res.json({}));',
      });
      expect(found.map((f) => f.file).sort()).toEqual([
        'pages/api/login.ts',
        'pages/api/signup.ts',
      ]);
    });

    it('follows a handler bound to an identifier', async () => {
      const found = await check({
        'pages/api/auth/login.ts':
          'const handler = (req, res) => res.json({});\nexport default handler;',
      });
      expect(found).toHaveLength(1);
    });
  });

  describe('middleware and config', () => {
    it('treats a rate limiter in middleware as covering every route', async () => {
      expect(
        await check({
          'middleware.ts': `${LIMITED}export async function middleware(req: Request) {\n  const { success } = await ratelimit.limit('ip');\n  return success ? undefined : new Response('Too many', { status: 429 });\n}`,
          'app/api/login/route.ts': 'export async function POST() { return Response.json({}); }',
          'app/actions.ts': "'use server';\nexport async function signUp() { return 1; }",
        }),
      ).toEqual([]);
    });

    it('does not treat unrelated middleware as rate limiting', async () => {
      const found = await check({
        'middleware.ts': 'export function middleware() { return undefined; }',
        'app/api/login/route.ts': 'export async function POST() { return Response.json({}); }',
      });
      expect(found).toHaveLength(1);
    });

    it('accepts custom helpers from rateLimitFunctions', async () => {
      const files = {
        'app/api/login/route.ts':
          'import { enforceLimit } from "@/lib/x";\nexport async function POST() {\n  await enforceLimit();\n  return Response.json({});\n}',
      };
      expect(await check(files)).toHaveLength(1);
      expect(await check(files, { rateLimitFunctions: ['enforceLimit'] })).toEqual([]);
      expect(await check(files, { rateLimitFunctions: ['enforce*'] })).toEqual([]);
    });

    it('can be turned off in config', async () => {
      const root = await audit(fixture('vulnerable-app'), { config: { rules: { NA011: 'off' } } });
      expect(root.findings.filter((f) => f.ruleId === RULE)).toEqual([]);
    });
  });

  describe('ambiguous names', () => {
    it('does not treat code / account style names as credential flows', async () => {
      expect(
        await check({
          'app/api/promo/verify-code/route.ts':
            'export async function POST() { return Response.json({}); }',
          'app/actions.ts':
            "'use server';\nexport async function createAccount() { return 1; }\nexport async function verifyCode() { return 1; }",
        }),
      ).toEqual([]);
    });

    it('terminates on mutually recursive helpers', async () => {
      const found = await check({
        'app/api/login/route.ts':
          'async function a() { return b(); }\nasync function b() { return a(); }\nexport async function POST() {\n  await a();\n  return Response.json({});\n}',
      });
      expect(found).toHaveLength(1);
    });
  });

  describe('isAuthActionName', () => {
    it('matches credential flows by name only', () => {
      expect(isAuthActionName('LoginAction')).toBe(true);
      expect(isAuthActionName('register')).toBe(true);
      expect(isAuthActionName('registerForEvent')).toBe(false);
      expect(isAuthActionName('forgot')).toBe(false);
    });
  });
});

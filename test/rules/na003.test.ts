import { describe, expect, it } from 'vitest';
import { audit } from '../../src/audit.js';
import { matcherCovers, patternPrefix } from '../../src/rules/na003-middleware-only-auth.js';
import { findingsFor, fixture } from '../helpers.js';

const RULE = 'NA003';

const MIDDLEWARE = `import { NextResponse } from 'next/server';
export async function middleware(req) {
  const session = await getSession(req);
  if (!session) return NextResponse.redirect(new URL('/login', req.url));
}
export const config = { matcher: ['/dashboard/:path*', '/api/admin/:path*'] };`;

describe('NA003 middleware-only-auth', () => {
  it('flags handlers and read-only actions that rely on middleware in the vulnerable fixture', async () => {
    const result = await audit(fixture('vulnerable-app'));
    const findings = result.findings.filter((f) => f.ruleId === RULE);
    expect(findings.map((f) => `${f.severity} ${f.file}:${f.line}`)).toEqual([
      'high app/api/admin/users/route.ts:5',
      'high pages/api/admin/export.ts:5',
      'medium app/dashboard/billing/actions.ts:6',
    ]);
    expect(findings[0]?.message).toContain('`GET /api/admin/users`');
    expect(findings[0]?.message).toContain('middleware.ts');
    expect(findings[0]?.message).toContain('CVE-2025-29927');
    expect(findings[2]?.message).toContain('`getInvoices`');
  });

  it('reports nothing for the clean fixture (handlers re-check the session)', async () => {
    const result = await audit(fixture('clean-app'));
    expect(result.findings.filter((f) => f.ruleId === RULE)).toEqual([]);
  });

  it('does nothing when there is no middleware, or middleware does not do auth', async () => {
    const route = 'export async function GET() { return Response.json(await db.user.findMany()); }';
    expect(await findingsFor(RULE, { 'app/api/admin/route.ts': route })).toEqual([]);
    expect(
      await findingsFor(RULE, {
        'middleware.ts': `export function middleware(req) { return NextResponse.next(); }`,
        'app/api/admin/route.ts': route,
      }),
    ).toEqual([]);
  });

  it('only reports routes covered by the matcher', async () => {
    const findings = await findingsFor(RULE, {
      'middleware.ts': MIDDLEWARE,
      'app/api/admin/route.ts': 'export async function GET() {}',
      'app/api/public/route.ts': 'export async function GET() {}',
      'app/(app)/dashboard/[team]/route.ts': 'export const POST = async () => {};',
    });
    expect(findings.map((f) => f.file)).toEqual([
      'app/(app)/dashboard/[team]/route.ts',
      'app/api/admin/route.ts',
    ]);
  });

  it('recognises next-auth / Clerk style middleware exports', async () => {
    const route = { 'app/api/me/route.ts': 'export async function GET() {}' };
    expect(
      await findingsFor(RULE, {
        'middleware.ts': `export { auth as middleware } from '@/auth';`,
        ...route,
      }),
    ).toHaveLength(1);
    expect(
      await findingsFor(RULE, {
        'middleware.ts': `export { default } from 'next-auth/middleware';`,
        ...route,
      }),
    ).toHaveLength(1);
    expect(
      await findingsFor(RULE, {
        'src/middleware.ts': `import { clerkMiddleware, createRouteMatcher } from '@clerk/nextjs/server';
const isPublicRoute = createRouteMatcher(['/api/webhooks(.*)']);
export default clerkMiddleware(async (auth, req) => { if (!isPublicRoute(req)) await auth.protect(); });`,
        'src/app/api/webhooks/route.ts': 'export async function POST() {}',
        'src/app/api/me/route.ts': 'export async function GET() {}',
      }),
    ).toEqual([expect.objectContaining({ file: 'src/app/api/me/route.ts' })]);
  });

  it('recognises hand-rolled cookie checks in Next.js 16 proxy.ts', async () => {
    const findings = await findingsFor(RULE, {
      'proxy.ts': `import { NextResponse } from 'next/server';
const protectedRoutes = ['/dashboard'];
const publicRoutes = ['/login', '/signup', '/'];
export default async function proxy(req) {
  const cookie = (await cookies()).get('session')?.value;
  const session = await decrypt(cookie);
  if (protectedRoutes.includes(req.nextUrl.pathname) && !session?.userId) {
    return NextResponse.redirect(new URL('/login', req.nextUrl));
  }
}
export const config = { matcher: ['/((?!api|_next/static|_next/image|.*\\\\.png$).*)'] };`,
      'app/dashboard/route.ts': 'export async function GET() {}',
      'app/settings/route.ts': 'export async function GET() {}',
      'app/api/admin/route.ts': 'export async function GET() {}',
    });
    // /api is excluded by the matcher, /settings is not in protectedRoutes.
    expect(findings.map((f) => f.file)).toEqual(['app/dashboard/route.ts']);
  });

  it('infers protected prefixes from pathname.startsWith checks', async () => {
    const findings = await findingsFor(RULE, {
      'middleware.ts': `export async function middleware(req) {
  if (req.nextUrl.pathname.startsWith('/_next')) return;
  if (req.nextUrl.pathname.startsWith('/admin') && !(await getToken({ req }))) {
    return NextResponse.redirect(new URL('/login', req.url));
  }
}`,
      'app/admin/stats/route.ts': 'export async function GET() {}',
      'app/blog/route.ts': 'export async function GET() {}',
    });
    expect(findings.map((f) => f.file)).toEqual(['app/admin/stats/route.ts']);
  });

  it('accepts handlers that check auth directly, via helpers or via wrappers', async () => {
    const findings = await findingsFor(RULE, {
      'middleware.ts': MIDDLEWARE,
      'lib/dal.ts': `export const requireAdmin = async () => { const s = await auth(); if (!s) throw new Error(); };`,
      'app/api/admin/a/route.ts': `export async function GET() { const s = await auth(); }`,
      'app/api/admin/b/route.ts': `import { requireAdmin } from '@/lib/dal';
export async function GET() { await requireAdmin(); }`,
      'app/api/admin/c/route.ts': `export const GET = withAuth(async (req) => Response.json({}));`,
      'pages/api/admin/d.ts': `async function handler(req, res) { const session = await getServerSession(req, res, opts); }
export default handler;`,
      'pages/api/admin/e.ts': `async function handler(req, res) { await verifyToken(req); }
export default withCors(handler);`,
    });
    expect(findings).toEqual([]);
  });

  it('skips auth-library endpoints and Pages Router private files', async () => {
    const findings = await findingsFor(RULE, {
      'middleware.ts': `export async function middleware(req) { if (!(await auth())) return Response.redirect('/login'); }`,
      'app/api/auth/[...nextauth]/route.ts': `export { handler as GET, handler as POST };`,
      'pages/api/_utils/db.ts': `export default function x() {}`,
    });
    expect(findings).toEqual([]);
  });

  it('reports `export { handler as GET }` endpoints', async () => {
    const findings = await findingsFor(RULE, {
      'middleware.ts': MIDDLEWARE,
      'app/api/admin/route.ts': `async function handler() { return Response.json([]); }
export { handler as GET, handler as POST };`,
    });
    expect(findings.map((f) => f.message.match(/`([A-Z]+) /)?.[1])).toEqual(['GET', 'POST']);
  });
});

describe('matcher helpers', () => {
  it('extracts literal prefixes', () => {
    expect(patternPrefix('/dashboard/:path*')).toBe('/dashboard');
    expect(patternPrefix('/admin/(.*)')).toBe('/admin');
    expect(patternPrefix('/:path*')).toBe('');
    expect(patternPrefix('/settings')).toBe('/settings');
  });

  it('handles negative lookahead matchers', () => {
    const covers = matcherCovers(['/((?!api|_next/static|_next/image|favicon.ico).*)']);
    expect(covers('/dashboard')).toBe(true);
    expect(covers('/api/users')).toBe(false);
    expect(covers('/_next/static/chunk.js')).toBe(false);
  });

  it('covers everything when there is no matcher', () => {
    expect(matcherCovers([])('/anything')).toBe(true);
  });
});

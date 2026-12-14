import { describe, expect, it } from 'vitest';
import { audit } from '../../src/audit.js';
import { findingsFor, fixture } from '../helpers.js';

const RULE = 'NA007';
const IMPORT = "import { redirect, permanentRedirect } from 'next/navigation';\n";

const page = (body: string, signature = '{ searchParams, params }') =>
  `${IMPORT}export default async function Page(${signature}) {\n${body}\n}`;

describe('NA007 open-redirect', () => {
  it('flags the vulnerable fixture and not the clean one', async () => {
    const bad = await audit(fixture('vulnerable-app'));
    const found = bad.findings.filter((f) => f.ruleId === RULE);
    expect(found.map((f) => `${f.severity} ${f.file}:${f.line}`)).toEqual([
      'medium app/login/page.tsx:10',
    ]);
    expect(found[0]?.message).toContain('redirect() redirects to a URL derived from request data');
    const good = await audit(fixture('clean-app'));
    expect(good.findings.filter((f) => f.ruleId === RULE)).toEqual([]);
  });

  it.each([
    ['a destructured searchParams value', 'const { next } = await searchParams;\nredirect(next);'],
    ['a member of awaited searchParams', 'const sp = await searchParams;\nredirect(sp.returnTo);'],
    ['a route param', 'redirect(params.url);'],
    ['permanentRedirect', 'permanentRedirect(searchParams.to);'],
    ['an aliased variable', 'const a = searchParams.next;\nconst b = a;\nredirect(b);'],
    ['a template that starts with the value', 'redirect(`${searchParams.next}/done`);'],
    ['a template with only "/" before the value', 'redirect(`/${searchParams.next}`);'],
    ['a concatenation', "redirect('/' + searchParams.next);"],
    ['a fallback expression', "redirect(searchParams.next ?? '/');"],
    ['a cast value', 'redirect(searchParams.next as string);'],
    ['decodeURIComponent', 'redirect(decodeURIComponent(searchParams.next));'],
    [
      'a Next 15 props.params value',
      'const { slug } = await props.params;\nredirect(slug);',
      'props',
    ],
    ['props.searchParams', 'redirect(props.searchParams.next);', 'props'],
    [
      'a let reassigned from request data',
      "let t = '/';\nif (x) t = searchParams.n;\nredirect(t);",
    ],
    ['optional chaining and bracket access', "redirect(searchParams?.['next']);"],
    ['useSearchParams()', "const sp = useSearchParams();\nredirect(sp.get('next'));"],
  ])('flags %s', async (_label, body, signature?: string) => {
    const findings = await findingsFor(RULE, { 'app/page.tsx': page(body, signature) });
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe('medium');
  });

  it('flags form data in a server action', async () => {
    const findings = await findingsFor(RULE, {
      'app/actions.ts': `'use server';\n${IMPORT}export async function go(formData: FormData) {\n  redirect(formData.get('to') as string);\n}`,
    });
    expect(findings.map((f) => f.line)).toEqual([4]);
  });

  it('flags request data in route handlers', async () => {
    const findings = await findingsFor(RULE, {
      'app/api/go/route.ts': `${IMPORT}export async function GET(request: Request) {\n  const url = new URL(request.url);\n  redirect(url.searchParams.get('to')!);\n}`,
    });
    expect(findings).toHaveLength(1);
  });

  it('flags request.nextUrl.searchParams and request bodies', async () => {
    const files = {
      'app/api/a/route.ts': `${IMPORT}export function GET(request) {\n  redirect(request.nextUrl.searchParams.get('to'));\n}`,
      'app/api/b/route.ts': `${IMPORT}export async function POST(req) {\n  const body = await req.formData();\n  redirect(body.get('to'));\n}`,
    };
    expect(await findingsFor(RULE, files)).toHaveLength(2);
  });

  it('does not crash on optional calls and spread arguments', async () => {
    const findings = await findingsFor(RULE, {
      'app/page.tsx': page('redirect?.(...args);\nredirect();'),
    });
    expect(findings).toEqual([]);
  });

  it('follows an aliased import', async () => {
    const findings = await findingsFor(RULE, {
      'app/page.tsx': `import { redirect as go } from 'next/navigation';\nexport default function P({ searchParams }) {\n  go(searchParams.next);\n}`,
    });
    expect(findings).toHaveLength(1);
  });

  it.each([
    ['a literal', "redirect('/login');"],
    ['a fixed path with a param suffix', 'redirect(`/posts/${params.slug}`);'],
    ['a fixed absolute origin', 'redirect(`https://example.com/${searchParams.next}`);'],
    ['a fixed prefix by concatenation', "redirect('/dashboard/' + params.id);"],
    ['a value from elsewhere', 'const to = getDestination();\nredirect(to);'],
    ['a mapped lookup', "const map = { a: '/a' };\nredirect(map.a);"],
    ['encodeURIComponent of a segment', 'redirect(encodeURIComponent(params.id));'],
    [
      'a pinned prefix then several request values',
      "redirect('/a/' + searchParams.x + searchParams.y);",
    ],
    ['a trusted base then request data', 'redirect(`${process.env.SITE_URL}/${params.id}`);'],
    ['a trusted base by concatenation', "redirect(BASE + '/' + params.id + searchParams.q);"],
    ['a request value guarding a literal', "redirect(searchParams.ok && '/done');"],
  ])('accepts %s', async (_label, body) => {
    expect(await findingsFor(RULE, { 'app/page.tsx': page(body) })).toEqual([]);
  });

  it('does not treat `//` or `/\\` prefixes as safe', async () => {
    const findings = await findingsFor(RULE, {
      'app/page.tsx': page('redirect(`//${params.host}`);\nredirect(`/\\\\${params.host}`);'),
    });
    expect(findings).toHaveLength(2);
  });

  it('ignores redirect() that does not come from next/navigation', async () => {
    const findings = await findingsFor(RULE, {
      'app/page.tsx': `import { redirect } from './my-redirect';\nexport default function P({ searchParams }) {\n  redirect(searchParams.next);\n}`,
      'lib/res.ts': `export function f(res, req) {\n  res.redirect(req.query.next);\n}`,
    });
    expect(findings).toEqual([]);
  });

  it('can be suppressed inline and configured off', async () => {
    const files = {
      'app/page.tsx': page(
        '// nextaudit-ignore NA007 -- validated upstream\nredirect(searchParams.next);',
      ),
    };
    expect(await findingsFor(RULE, files)).toEqual([]);
    expect(
      await findingsFor(
        RULE,
        { 'app/page.tsx': page('redirect(searchParams.next);') },
        { rules: { NA007: 'off' } },
      ),
    ).toEqual([]);
  });

  describe('guards (allowlists and same-origin checks)', () => {
    const GUARD_SAFE =
      "next.startsWith('/') && !next.startsWith('//') && !next.startsWith('/\\\\')";
    const pre = 'const { next } = await searchParams;\n';

    it.each([
      ['a relative-path ternary', `${pre}redirect(${GUARD_SAFE} ? next : '/');`],
      ['a derived const', `${pre}const target = ${GUARD_SAFE} ? next : '/';\nredirect(target);`],
      ['an && guard', `${pre}${GUARD_SAFE} && redirect(next);`],
      ['an if block', `${pre}if (${GUARD_SAFE}) {\n  redirect(next);\n}`],
      [
        'an early return on the negated check',
        `${pre}if (!(${GUARD_SAFE})) return null;\nredirect(next);`,
      ],
      [
        'an early return with several checks',
        `${pre}if (!next.startsWith('/') || next.startsWith('//') || next.startsWith('/\\\\')) {\n  throw new Error('bad');\n}\nredirect(next);`,
      ],
      [
        'a reset to a safe value',
        `let next = searchParams.next;\nif (!next.startsWith('/') || next.startsWith('//') || next.includes('\\\\')) next = '/';\nredirect(next);`,
      ],
      ['a regex check', `${pre}if (/^\\/(?![\\/\\\\])/.test(next)) redirect(next);`],
      ['a regex character class', `${pre}if (/^\\/[^\\/\\\\]/.test(next)) redirect(next);`],
      [
        'an array allowlist',
        `${pre}const ALLOWED = ['/a', '/b'];\nif (ALLOWED.includes(next)) redirect(next);`,
      ],
      ['an inline array allowlist', `${pre}if (['/a', '/b'].includes(next)) redirect(next);`],
      ['a Set allowlist', `${pre}if (new Set(['/a']).has(next)) redirect(next);`],
      ['an equality check', `${pre}if (next === '/dashboard') redirect(next);`],
      ['a notFound() bailout', `${pre}if (next !== '/a') notFound();\nredirect(next);`],
      [
        'a pinned absolute prefix check',
        `${pre}if (next.startsWith('https://example.com/')) redirect(next);`,
      ],
      [
        'a same-origin URL check',
        `${pre}const target = new URL(next, 'https://example.com');\nif (target.origin !== 'https://example.com') return null;\nredirect(target.toString());`,
      ],
      [
        'a same-origin check against a trusted origin',
        `${pre}const target = new URL(next, process.env.SITE_URL);\nif (target.origin === process.env.SITE_URL) redirect(target.href);`,
      ],
    ])('accepts %s', async (_label, body) => {
      expect(await findingsFor(RULE, { 'app/page.tsx': page(body) })).toEqual([]);
    });

    it.each([
      [
        'only a leading-slash check (protocol-relative bypass)',
        `${pre}if (next.startsWith('/')) redirect(next);`,
      ],
      [
        'a slash check that misses a backslash',
        `${pre}if (next.startsWith('/') && !next.startsWith('//')) redirect(next);`,
      ],
      [
        'an || guard that is not exclusive',
        `${pre}if (next.startsWith('/') || ok) redirect(next);`,
      ],
      [
        'a guard on another variable',
        `${pre}const other = '/a';\nif (other.startsWith('https://example.com/')) redirect(next);`,
      ],
      [
        'a redirect outside the guarded branch',
        `${pre}if (${GUARD_SAFE}) {\n  log();\n}\nredirect(next);`,
      ],
      ['the unsafe branch of a ternary', `${pre}redirect(${GUARD_SAFE} ? '/' : next);`],
      [
        'an early return that is not guarded by a negated check',
        `${pre}if (next.startsWith('/')) return null;\nredirect(next);`,
      ],
      [
        'a guard that does not exit',
        `${pre}if (!next.startsWith('/') || next.startsWith('//') || next.includes('\\\\')) {\n  log(next);\n}\nredirect(next);`,
      ],
      [
        'an allowlist that comes from the request',
        `${pre}const allowed = searchParams.allowed;\nif (allowed.includes(next)) redirect(next);`,
      ],
      [
        'a request value mixed with a guarded one',
        `${pre}if (${GUARD_SAFE}) redirect(next + searchParams.more);`,
      ],
      [
        'an origin check against another request value',
        `${pre}const target = new URL(next, 'https://example.com');\nif (target.origin === searchParams.o) redirect(target.href);`,
      ],
      ['a regex that only checks the first slash', `${pre}if (/^\\//.test(next)) redirect(next);`],
    ])('still flags %s', async (_label, body) => {
      expect(await findingsFor(RULE, { 'app/page.tsx': page(body) })).toHaveLength(1);
    });

    it.each([
      [
        'a second request source next to a guarded value',
        `const next = searchParams.next;\nredirect(${GUARD_SAFE} ? next : searchParams.other);`,
      ],
      [
        'a request.query source mixed into a guarded value',
        `const next = searchParams.next;\nif (!(${GUARD_SAFE})) return;\nredirect(request.query.b + next);`,
      ],
      [
        'a guarded value that is reassigned afterwards',
        `let next = searchParams.next;\nif (!(${GUARD_SAFE})) return;\nnext = searchParams.other;\nredirect(next);`,
      ],
      [
        'a guarded value reassigned inside the guarded branch',
        `let next = searchParams.next;\nif (${GUARD_SAFE}) {\n  next = searchParams.other;\n  redirect(next);\n}`,
      ],
      [
        'a regex with an alternative that allows absolute URLs',
        `const { next } = await searchParams;\nif (/^\\/[^\\/\\\\]|^https?:\\/\\//.test(next)) redirect(next);`,
      ],
      [
        'a multiline regex',
        `const { next } = await searchParams;\nif (/^\\/[^\\/\\\\]/m.test(next)) redirect(next);`,
      ],
      [
        'a reset of one value that vouches for another',
        `let a = searchParams.a;\nlet b = searchParams.b;\nconst A = ['/x'];\nif (!(A.includes(a) && A.includes(b))) a = '/';\nredirect(b);`,
      ],
      [
        'an allowlist that is not a constant list',
        `const { next } = await searchParams;\nconst seen = [next];\nif (seen.includes(next)) redirect(next);`,
      ],
      [
        'an origin compared with a request header',
        `const { next } = await searchParams;\nconst t = new URL(next, 'https://example.com');\nif (t.origin === request.headers.get('origin')) redirect(t.href);`,
      ],
    ])('still flags %s', async (_label, body) => {
      expect(await findingsFor(RULE, { 'app/page.tsx': page(body) })).toHaveLength(1);
    });

    it('does not let a guarded local in one function vouch for the same name in another', async () => {
      const findings = await findingsFor(RULE, {
        'app/page.tsx': `${IMPORT}function a({ searchParams }) {\n  const n = searchParams.n;\n  const target = ${GUARD_SAFE.replaceAll('next', 'n')} ? n : '/';\n  redirect(target);\n}\nexport default function b({ searchParams }) {\n  const target = searchParams.x;\n  redirect(target);\n}`,
      });
      expect(findings.map((f) => f.line)).toEqual([9]);
    });

    it('guards NextResponse.redirect() in a route handler', async () => {
      const head = "import { NextResponse } from 'next/server';\n";
      const handler = (check: string) =>
        `${head}export async function GET(request: Request) {\n  const to = request.nextUrl.searchParams.get('next') ?? '/';\n  ${check}\n  return NextResponse.redirect(new URL(to, request.url));\n}`;
      const safe = await findingsFor(RULE, {
        'app/api/a/route.ts': handler(
          "if (!to.startsWith('/') || to.startsWith('//') || to.includes('\\\\')) return new Response('bad', { status: 400 });",
        ),
      });
      expect(safe).toEqual([]);
      const unsafe = await findingsFor(RULE, {
        'app/api/a/route.ts': handler("if (!to) return new Response('bad', { status: 400 });"),
      });
      expect(unsafe).toHaveLength(1);
    });
  });

  describe('NextResponse.redirect() / Response.redirect()', () => {
    const NR = "import { NextResponse } from 'next/server';\n";
    const route = (body: string, head = NR) =>
      `${head}export async function GET(request: Request) {\n${body}\n}`;

    it.each([
      ['a query value', "return NextResponse.redirect(request.nextUrl.searchParams.get('to')!);"],
      [
        'new URL(value, base)',
        "const to = request.nextUrl.searchParams.get('next')!;\nreturn NextResponse.redirect(new URL(to, request.url));",
      ],
      [
        'new URL(value) from a parsed request url',
        "const { searchParams } = new URL(request.url);\nreturn NextResponse.redirect(new URL(searchParams.get('to')!));",
      ],
      [
        'a request body value',
        'const body = await request.json();\nreturn NextResponse.redirect(body.url);',
      ],
      [
        'a status argument',
        "return NextResponse.redirect(request.nextUrl.searchParams.get('to')!, 307);",
      ],
    ])('flags %s', async (_label, body) => {
      const findings = await findingsFor(RULE, { 'app/api/go/route.ts': route(body) });
      expect(findings).toHaveLength(1);
      expect(findings[0]?.message).toContain('NextResponse.redirect() redirects to a URL');
    });

    it('flags NextResponse.redirect() in middleware and aliased imports', async () => {
      const findings = await findingsFor(RULE, {
        'middleware.ts': `import { NextResponse as NR } from 'next/server';\nexport function middleware(req) {\n  const next = req.nextUrl.searchParams.get('next');\n  return NR.redirect(new URL(next, req.url));\n}`,
      });
      expect(findings.map((f) => f.line)).toEqual([4]);
      expect(findings[0]?.message).toContain('NR.redirect()');
    });

    it('flags the global Response.redirect()', async () => {
      const findings = await findingsFor(RULE, {
        'app/api/go/route.ts': route(
          "return Response.redirect(new URL(request.url).searchParams.get('to')!);",
          '',
        ),
      });
      expect(findings).toHaveLength(1);
    });

    it('flags route params', async () => {
      const findings = await findingsFor(RULE, {
        'app/go/[to]/route.ts': `${NR}export async function GET(_req, { params }) {\n  const { to } = await params;\n  return NextResponse.redirect(to);\n}`,
      });
      expect(findings).toHaveLength(1);
    });

    it.each([
      [
        'a fixed path against the request url',
        "return NextResponse.redirect(new URL('/login', request.url));",
      ],
      [
        'a path with a request suffix',
        'return NextResponse.redirect(new URL(`/posts/${request.nextUrl.searchParams.get("id")}`, request.url));',
      ],
      [
        'a cloned nextUrl',
        "const url = request.nextUrl.clone();\nurl.pathname = '/login';\nreturn NextResponse.redirect(url);",
      ],
      ['the request url itself', 'return NextResponse.redirect(request.url);'],
      [
        'a trusted base',
        "return NextResponse.redirect(`${process.env.SITE_URL}/x/${request.nextUrl.searchParams.get('id')}`);",
      ],
    ])('accepts %s', async (_label, body) => {
      expect(await findingsFor(RULE, { 'app/api/go/route.ts': route(body) })).toEqual([]);
    });

    it('follows URL objects through locals and destructuring', async () => {
      const files = {
        'app/api/a/route.ts': route(
          "const url = new URL(request.url);\nconst { searchParams: sp } = url;\nreturn NextResponse.redirect(new URL(sp.get('to')!, request.url));",
        ),
        'middleware.ts': `${NR}export function middleware(req) {\n  const { nextUrl } = req;\n  const { searchParams } = nextUrl;\n  return NextResponse.redirect(searchParams.get('to'));\n}`,
        'app/api/b/route.ts': route(
          "const { searchParams } = request.nextUrl;\nreturn NextResponse.redirect(searchParams.get('to')!);",
        ),
        'app/api/c/route.ts': route(
          "return Response.redirect(request.nextUrl.searchParams.get('to')!);",
        ),
      };
      const found = await findingsFor(RULE, files);
      expect(found.map((f) => f.file).sort()).toEqual([
        'app/api/a/route.ts',
        'app/api/b/route.ts',
        'app/api/c/route.ts',
        'middleware.ts',
      ]);
    });

    it('does not seed searchParams from a constant URL or a tainted base only', async () => {
      const files = {
        'app/api/a/route.ts': route(
          "const { searchParams } = new URL('https://example.com/?x=/a');\nreturn NextResponse.redirect(new URL(searchParams.get('x')!, request.url));",
        ),
        'app/api/b/route.ts': route(
          "return NextResponse.redirect(new URL('/a', request.nextUrl.searchParams.get('base')!));",
        ),
      };
      expect(await findingsFor(RULE, files)).toEqual([]);
    });

    it('ignores a Response parameter that shadows the global', async () => {
      const findings = await findingsFor(RULE, {
        'lib/a.ts':
          "export function f(Response, request) {\n  return Response.redirect(request.nextUrl.searchParams.get('t'));\n}",
      });
      expect(findings).toEqual([]);
    });

    it('ignores other redirect() methods and shadowed Response', async () => {
      const findings = await findingsFor(RULE, {
        'lib/a.ts': `export function f(res, req) {\n  return res.redirect(req.query.next);\n}`,
        'lib/b.ts': `import { Response } from './response';\nexport function f(searchParams) {\n  return Response.redirect(searchParams.next);\n}`,
        'lib/c.ts': `import { NextResponse } from './mine';\nexport function f({ searchParams }) {\n  return NextResponse.redirect(searchParams.next);\n}`,
      });
      expect(findings).toEqual([]);
    });
  });

  describe('hostname allowlists', () => {
    it('accepts LIST.includes(url.hostname) as a guard for the value the URL was built from', async () => {
      const findings = await findingsFor(RULE, {
        'app/page.tsx': page(
          "const HOSTS = ['example.com'];\nconst { next } = await searchParams;\nconst target = new URL(next);\nif (!HOSTS.includes(target.hostname)) redirect('/');\nredirect(next);",
        ),
      });
      expect(findings).toEqual([]);
    });

    it('does not accept a check on an unrelated URL, or on the protocol', async () => {
      const unrelated = await findingsFor(RULE, {
        'app/page.tsx': page(
          "const HOSTS = ['example.com'];\nconst { next } = await searchParams;\nconst other = new URL('https://x.example');\nif (!HOSTS.includes(other.hostname)) redirect('/');\nredirect(next);",
        ),
      });
      expect(unrelated).toHaveLength(1);
      const protocol = await findingsFor(RULE, {
        'app/page.tsx': page(
          "const P = ['https:'];\nconst { next } = await searchParams;\nconst target = new URL(next);\nif (!P.includes(target.protocol)) redirect('/');\nredirect(next);",
        ),
      });
      expect(protocol).toHaveLength(1);
    });
  });

  it('treats a fixed host followed by ? or # as pinned', async () => {
    const findings = await findingsFor(RULE, {
      'app/page.tsx': page('redirect(`https://example.com?next=${searchParams.next}`);'),
    });
    expect(findings).toEqual([]);
  });
});

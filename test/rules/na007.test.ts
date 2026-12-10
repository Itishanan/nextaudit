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
});

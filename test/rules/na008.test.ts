import { describe, expect, it } from 'vitest';
import { audit } from '../../src/audit.js';
import { findingsFor, fixture } from '../helpers.js';

const RULE = 'NA008';

const route = (body: string) => `export async function POST(request: Request) {\n${body}\n}`;
const check = (files: Record<string, string>) => findingsFor(RULE, files);

describe('NA008 ssrf', () => {
  it('flags the vulnerable fixture and not the clean one', async () => {
    const bad = await audit(fixture('vulnerable-app'));
    const found = bad.findings.filter((f) => f.ruleId === RULE);
    expect(found.map((f) => `${f.severity} ${f.file}:${f.line}`)).toEqual([
      'high app/api/proxy/route.ts:3',
    ]);
    expect(found[0]?.message).toContain('fetch() requests a URL derived from request data');
    const good = await audit(fixture('clean-app'));
    expect(good.findings.filter((f) => f.ruleId === RULE)).toEqual([]);
  });

  it.each([
    ['a destructured request body', 'const { url } = await request.json();\nawait fetch(url);'],
    ['a member of the parsed body', 'const body = await request.json();\nawait fetch(body.url);'],
    ['an inline request.json() member', 'await fetch((await request.json()).url);'],
    [
      'a query-string value',
      "const u = new URL(request.url).searchParams.get('u');\nawait fetch(u!);",
    ],
    [
      'nextUrl.searchParams',
      "const u = request.nextUrl.searchParams.get('u');\nawait fetch(u as string);",
    ],
    ['form data', "const fd = await request.formData();\nawait fetch(fd.get('u') as string);"],
    [
      'an aliased variable',
      'const { url } = await request.json();\nconst a = url;\nconst b = a;\nawait fetch(b);',
    ],
    [
      'a template starting with the value',
      'const { host } = await request.json();\nawait fetch(`${host}/api`);',
    ],
    [
      'a template with a scheme-only prefix',
      'const { host } = await request.json();\nawait fetch(`https://${host}/x`);',
    ],
    [
      'a concatenation starting with the value',
      'const { u } = await request.json();\nawait fetch(u + "/x");',
    ],
    [
      'a fallback expression',
      "const { u } = await request.json();\nawait fetch(u ?? 'https://example.com');",
    ],
    ['a new URL() wrapper', 'const { u } = await request.json();\nawait fetch(new URL(u));'],
    [
      'a let reassigned from request data',
      "let t = 'https://example.com';\nif (request) t = (await request.json()).u;\nawait fetch(t);",
    ],
  ])('flags fetch with %s', async (_label, body) => {
    const findings = await check({ 'app/api/x/route.ts': route(body) });
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe('high');
  });

  it('flags route params and searchParams in pages and handlers', async () => {
    const page = await check({
      'app/p/page.tsx':
        'export default async function Page({ searchParams }) {\n  const { src } = await searchParams;\n  const r = await fetch(src);\n  return null;\n}',
    });
    expect(page.map((f) => f.line)).toEqual([3]);
    const handler = await check({
      'app/api/[id]/route.ts':
        'export async function GET(req: Request, { params }) {\n  const { target } = await params;\n  return fetch(target);\n}',
    });
    expect(handler.map((f) => f.line)).toEqual([3]);
  });

  it('flags form data in a server action', async () => {
    const findings = await check({
      'app/actions.ts':
        "'use server';\nexport async function importFeed(formData: FormData) {\n  await fetch(formData.get('feed') as string);\n}",
    });
    expect(findings.map((f) => f.line)).toEqual([3]);
  });

  it('flags Pages Router API routes (req.query / req.body)', async () => {
    const findings = await check({
      'pages/api/proxy.ts':
        'export default async function handler(req, res) {\n  const r = await fetch(req.query.url as string);\n  const s = await fetch(req.body.url);\n  res.end();\n}',
    });
    expect(findings.map((f) => f.line)).toEqual([2, 3]);
  });

  it.each([
    [
      'axios.get',
      "import axios from 'axios';\nexport async function POST(request: Request) {\n  const { u } = await request.json();\n  await axios.get(u);\n}",
    ],
    [
      'axios()',
      "import axios from 'axios';\nexport async function POST(request: Request) {\n  const { u } = await request.json();\n  await axios(u);\n}",
    ],
    [
      'got',
      "import got from 'got';\nexport async function POST(request: Request) {\n  const { u } = await request.json();\n  await got(u);\n}",
    ],
    [
      'got.post',
      "import got from 'got';\nexport async function POST(request: Request) {\n  const { u } = await request.json();\n  await got.post(u);\n}",
    ],
    [
      'undici fetch',
      "import { fetch } from 'undici';\nexport async function POST(request: Request) {\n  const { u } = await request.json();\n  await fetch(u);\n}",
    ],
    [
      'undici.request',
      "import { request as rq } from 'undici';\nexport async function POST(request: Request) {\n  const { u } = await request.json();\n  await rq(u);\n}",
    ],
    [
      'renamed default import',
      "import http from 'axios';\nexport async function POST(request: Request) {\n  const { u } = await request.json();\n  await http.get(u);\n}",
    ],
  ])('flags %s', async (_label, code) => {
    expect(await check({ 'app/api/x/route.ts': code })).toHaveLength(1);
  });

  it.each([
    ['a fixed URL', "await fetch('https://api.example.com/x');"],
    [
      'a fixed host with a request value in the path',
      'const { id } = await request.json();\nawait fetch(`https://api.example.com/items/${id}`);',
    ],
    [
      'a fixed host in concatenation',
      "const { id } = await request.json();\nawait fetch('https://api.example.com/items/' + id);",
    ],
    [
      'an env-based base URL',
      'const { id } = await request.json();\nawait fetch(`${process.env.API_URL}/items/${id}`);',
    ],
    [
      'a constant base concatenated with a request value',
      "const BASE = 'https://api.example.com';\nconst { id } = await request.json();\nawait fetch(BASE + '/items/' + id);",
    ],
    [
      'a numeric id',
      'const { id } = await request.json();\nawait fetch(`${process.env.API}/${Number(id)}`);',
    ],
    [
      'a value that is not request data',
      'const url = process.env.WEBHOOK_URL!;\nawait fetch(url);',
    ],
    [
      'a body field used only as the request body',
      "const data = await request.json();\nawait fetch('https://api.example.com/x', { method: 'POST', body: JSON.stringify(data) });",
    ],
    [
      'an allowlisted host',
      "const HOSTS = ['api.example.com'];\nconst { u } = await request.json();\nconst target = new URL(u);\nif (!HOSTS.includes(target.hostname)) return new Response('no', { status: 403 });\nawait fetch(target);",
    ],
    [
      'an allowlisted host in an if',
      "const HOSTS = new Set(['api.example.com']);\nconst { u } = await request.json();\nconst target = new URL(u);\nif (HOSTS.has(target.host)) {\n  await fetch(target);\n}",
    ],
    [
      'a lookup table',
      "const SOURCES = { a: 'https://a.example.com', b: 'https://b.example.com' };\nconst { key } = await request.json();\nawait fetch(SOURCES[key]);",
    ],
    [
      'a same-origin check',
      "const { u } = await request.json();\nconst target = new URL(u, process.env.SITE_URL);\nif (target.origin !== process.env.SITE_URL) throw new Error('no');\nawait fetch(target);",
    ],
  ])('does not flag %s', async (_label, body) => {
    expect(await check({ 'app/api/x/route.ts': route(body) })).toEqual([]);
  });

  it('does not flag client components', async () => {
    const findings = await check({
      'app/c.tsx':
        "'use client';\nimport { useSearchParams } from 'next/navigation';\nexport function C() {\n  const sp = useSearchParams();\n  fetch(sp.get('u')!);\n  return null;\n}",
    });
    expect(findings).toEqual([]);
  });

  it('does not flag a locally defined or shadowed fetch', async () => {
    const local = await check({
      'app/api/x/route.ts':
        "import { fetch } from './my-http';\nexport async function POST(request: Request) {\n  const { u } = await request.json();\n  await fetch(u);\n}",
    });
    expect(local).toEqual([]);
    const param = await check({
      'app/api/y/route.ts':
        'export async function run(fetch, request) {\n  const { u } = await request.json();\n  await fetch(u);\n}',
    });
    expect(param).toEqual([]);
  });

  it('does not flag unrelated methods named like HTTP verbs', async () => {
    const findings = await check({
      'app/api/x/route.ts': route(
        'const { u } = await request.json();\ncache.get(u);\nmap.get(u);',
      ),
    });
    expect(findings).toEqual([]);
  });

  it('can be suppressed inline and turned off in config', async () => {
    const code = route(
      'const { u } = await request.json();\n// nextaudit-ignore NA008 -- validated upstream\nawait fetch(u);',
    );
    expect(await check({ 'app/api/x/route.ts': code })).toEqual([]);
    const off = await findingsFor(
      RULE,
      { 'app/api/x/route.ts': route('const { u } = await request.json();\nawait fetch(u);') },
      { rules: { NA008: 'off' } },
    );
    expect(off).toEqual([]);
  });

  it('does not leak taint between functions in the same file', async () => {
    const findings = await check({
      'app/api/x/route.ts': [
        'export async function POST(request: Request) {',
        '  const { url } = await request.json();',
        '  return Response.json({ url });',
        '}',
        'export async function GET() {',
        "  const url = 'https://a.example.com';",
        '  return fetch(url);',
        '}',
        'async function ping(url: string) {',
        '  return fetch(url);',
        '}',
      ].join('\n'),
    });
    expect(findings).toEqual([]);
  });

  it('still flags every vulnerable handler in a multi-function file', async () => {
    const findings = await check({
      'app/api/x/route.ts': [
        'export async function POST(request: Request) {',
        '  const { url } = await request.json();',
        '  return fetch(url);',
        '}',
        'export const PUT = async (request: Request) => {',
        '  const { url } = await request.json();',
        '  return fetch(url);',
        '};',
      ].join('\n'),
    });
    expect(findings.map((f) => f.line)).toEqual([3, 7]);
  });

  it('keeps top-level allowlists visible to handlers', async () => {
    const findings = await check({
      'app/api/x/route.ts': [
        "const HOSTS = ['api.example.com'];",
        'export async function POST(request: Request) {',
        '  const { u } = await request.json();',
        '  const t = new URL(u);',
        "  if (!HOSTS.includes(t.hostname)) throw new Error('no');",
        '  return fetch(t);',
        '}',
      ].join('\n'),
    });
    expect(findings).toEqual([]);
  });

  it('flags the URL inside config objects and Request', async () => {
    const files = {
      'app/api/a/route.ts':
        "import axios from 'axios';\nexport async function POST(request: Request) {\n  const { u } = await request.json();\n  await axios({ url: u, method: 'get' });\n}",
      'app/api/b/route.ts':
        'export async function POST(request: Request) {\n  const { u } = await request.json();\n  await fetch(new Request(u));\n}',
      'app/api/c/route.ts':
        "import { got } from 'got';\nexport async function POST(request: Request) {\n  const { u } = await request.json();\n  await got(u);\n}",
      'app/api/d/route.ts':
        "import { ofetch } from 'ofetch';\nexport async function POST(request: Request) {\n  const { u } = await request.json();\n  await ofetch(u);\n}",
    };
    const findings = await check(files);
    expect(findings.map((f) => f.file).sort()).toEqual([
      'app/api/a/route.ts',
      'app/api/b/route.ts',
      'app/api/c/route.ts',
      'app/api/d/route.ts',
    ]);
  });

  it('does not flag config objects with a fixed url', async () => {
    const findings = await check({
      'app/api/a/route.ts':
        "import axios from 'axios';\nexport async function POST(request: Request) {\n  const { u } = await request.json();\n  await axios({ url: 'https://api.example.com/x', data: u });\n}",
    });
    expect(findings).toEqual([]);
  });

  it('treats a fixed host followed by ? or # as pinned', async () => {
    const findings = await check({
      'app/api/x/route.ts': route(
        "const { q } = await request.json();\nawait fetch(`https://api.example.com?q=${q}`);\nawait fetch('https://api.example.com?q=' + q);",
      ),
    });
    expect(findings).toEqual([]);
  });

  it('still flags userinfo tricks after a fixed scheme', async () => {
    const findings = await check({
      'app/api/x/route.ts': route(
        'const { h } = await request.json();\nawait fetch(`https://api.example.com@${h}/x`);',
      ),
    });
    expect(findings).toHaveLength(1);
  });
});

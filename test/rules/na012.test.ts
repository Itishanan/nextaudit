import { describe, expect, it } from 'vitest';
import { audit } from '../../src/audit.js';
import { findingsFor, fixture } from '../helpers.js';

const RULE = 'NA012';
const PKG = JSON.stringify({ dependencies: { next: '15.5.29' } });
const run = (code: string, file = 'app/api/login/route.ts') =>
  findingsFor(RULE, { 'package.json': PKG, [file]: code });
const HDR = "import { cookies } from 'next/headers';\n";
const FULL = "{ httpOnly: true, secure: true, sameSite: 'lax' }";

describe('NA012 insecure-cookies', () => {
  it('flags the vulnerable fixture and not the clean one', async () => {
    const bad = await audit(fixture('vulnerable-app'));
    const found = bad.findings.filter((f) => f.ruleId === RULE);
    expect(found.map((f) => `${f.severity} ${f.file}:${f.line}`)).toEqual([
      'medium app/api/session/route.ts:6',
    ]);
    expect(found[0]?.message).toContain('Cookie `session`');
    expect(found[0]?.message).toContain('no `httpOnly`');
    const good = await audit(fixture('clean-app'));
    expect(good.findings.filter((f) => f.ruleId === RULE)).toEqual([]);
  });

  it.each([
    ['cookies().set without options', `${HDR}export const a = () => cookies().set('session', t);`],
    [
      'awaited cookies()',
      `${HDR}export const a = async () => (await cookies()).set('session', t, { path: '/' });`,
    ],
    [
      'a cookie store variable',
      `${HDR}export async function a() { const jar = await cookies(); jar.set('auth-token', t); }`,
    ],
    [
      'an aliased import',
      `import { cookies as c } from 'next/headers';\nexport const a = async () => (await c()).set('session', t);`,
    ],
    [
      'httpOnly: false',
      `${HDR}export const a = () => cookies().set('session', t, { httpOnly: false, secure: true, sameSite: 'lax' });`,
    ],
    [
      'secure: false only',
      `${HDR}export const a = () => cookies().set('session', t, { httpOnly: true, secure: false, sameSite: 'lax' });`,
    ],
    [
      'sameSite none',
      `${HDR}export const a = () => cookies().set('session', t, { httpOnly: true, secure: true, sameSite: 'none' });`,
    ],
    [
      'missing sameSite only',
      `${HDR}export const a = () => cookies().set('session', t, { httpOnly: true, secure: true });`,
    ],
    [
      'the object form',
      `${HDR}export const a = () => cookies().set({ name: 'jwt', value: t, path: '/' });`,
    ],
    ['a response cookie jar', "export const a = (response) => response.cookies.set('session', t);"],
    [
      'NextResponse.next()',
      "import { NextResponse } from 'next/server';\nexport const a = () => NextResponse.next().cookies.set('sessionid', t);",
    ],
    [
      'a name held in a const',
      `${HDR}const NAME = 'access_token';\nexport const a = () => cookies().set(NAME, t);`,
    ],
    [
      'an unresolvable name that reads as a session',
      `${HDR}export const a = () => cookies().set(SESSION_COOKIE, t);`,
    ],
    [
      'options in a const',
      `${HDR}const opts = { httpOnly: false };\nexport const a = () => cookies().set('session', t, opts);`,
    ],
    [
      'a spread that does not fix it',
      `${HDR}const base = { path: '/' };\nexport const a = () => cookies().set('session', t, { ...base });`,
    ],
    [
      'a function-local options object that disables httpOnly',
      `${HDR}export async function a() { const o = { httpOnly: false }; (await cookies()).set('session', t, o); }`,
    ],
    [
      'a shadowed const that is unsafe',
      `${HDR}const o = ${FULL};\nexport async function a() { const o = { path: '/' }; (await cookies()).set('session', t, o); }`,
    ],
    [
      'a local helper returning unsafe options',
      `${HDR}const opts = () => ({ path: '/' });\nexport const a = () => cookies().set('session', t, opts());`,
    ],
    [
      'a namespace import',
      "import * as h from 'next/headers';\nexport const a = async () => (await h.cookies()).set('session', t);",
    ],
    [
      'an aliased cookie store',
      `${HDR}export async function a() { const jar = await cookies(); const j2 = jar; j2.set('session', t); }`,
    ],
    [
      'httpOnly: 0',
      `${HDR}export const a = () => cookies().set('session', t, { httpOnly: 0, secure: true, sameSite: 'lax' });`,
    ],
    [
      'httpOnly: false after an unknown spread',
      `${HDR}export const a = () => cookies().set('session', t, { ...opts, httpOnly: false, secure: true, sameSite: 'lax' });`,
    ],
  ])('flags %s', async (_label, code) => {
    expect(await run(code)).toHaveLength(1);
  });

  it.each([
    ['all flags set', `${HDR}export const a = () => cookies().set('session', t, ${FULL});`],
    [
      'sameSite strict',
      `${HDR}export const a = () => cookies().set('session', t, { httpOnly: true, secure: true, sameSite: 'strict' });`,
    ],
    [
      'secure from NODE_ENV',
      `${HDR}export const a = () => cookies().set('session', t, { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax' });`,
    ],
    [
      'flags via a const object',
      `${HDR}const opts = ${FULL};\nexport const a = () => cookies().set('session', t, opts);`,
    ],
    [
      'flags via spread of a const',
      `${HDR}const base = ${FULL};\nexport const a = () => cookies().set('session', t, { ...base, maxAge: 60 });`,
    ],
    [
      'the object form with all flags',
      `${HDR}export const a = () => cookies().set({ name: 'session', value: t, httpOnly: true, secure: true, sameSite: 'lax' });`,
    ],
    [
      'options from an unknown helper',
      `${HDR}export const a = () => cookies().set('session', t, sessionOptions());`,
    ],
    [
      'an imported options object',
      `import { opts } from './opts';\n${HDR}export const a = () => cookies().set('session', t, opts);`,
    ],
    [
      'a spread of an unknown object',
      `${HDR}export const a = () => cookies().set('session', t, { ...opts });`,
    ],
    ['a non-session cookie', `${HDR}export const a = () => cookies().set('theme', 'dark');`],
    ['a locale cookie', `${HDR}export const a = () => cookies().set('NEXT_LOCALE', 'en');`],
    [
      'a CSRF cookie that scripts must read',
      `${HDR}export const a = () => cookies().set('csrf-token', t, { secure: true });`,
    ],
    ['an author filter cookie', `${HDR}export const a = () => cookies().set('author', 'x');`],
    [
      'clearing with an empty value',
      `${HDR}export const a = () => cookies().set('session', '', { path: '/' });`,
    ],
    [
      'clearing with maxAge 0',
      `${HDR}export const a = () => cookies().set('session', t, { maxAge: 0 });`,
    ],
    [
      'clearing with a 1970 expiry',
      `${HDR}export const a = () => cookies().set('session', t, { expires: new Date(0) });`,
    ],
    ['delete()', `${HDR}export const a = () => cookies().delete('session');`],
    [
      'request.cookies.set (not a Set-Cookie)',
      "export const a = (request) => request.cookies.set('session', t);",
    ],
    [
      'a Map named cookies',
      "const cookies = new Map();\nexport const a = () => cookies.set('session', t);",
    ],
    [
      'an unrelated cookies() function',
      "function cookies() { return new Map(); }\nexport const a = () => cookies().set('session', t);",
    ],
    [
      'a shadowed const that is safe',
      `${HDR}const o = { path: '/' };\nexport async function a() { const o = ${FULL}; (await cookies()).set('session', t, o); }`,
    ],
    [
      'a parameter shadowing a top-level const',
      `${HDR}const o = { path: '/' };\nexport async function a(o) { (await cookies()).set('session', t, o); }`,
    ],
    [
      'a Map named like a store in another function',
      `${HDR}export async function a() { const jar = await cookies(); jar.get('x'); }\nexport function b() { const jar = new Map(); jar.set('session', 1); }`,
    ],
    ['ctx.request.cookies', "export const a = (ctx) => ctx.request.cookies.set('session', t);"],
    ['nextReq.cookies', "export const a = (nextReq) => nextReq.cookies.set('session', t);"],
    [
      'clearing with maxAge -1',
      `${HDR}export const a = () => cookies().set('session', t, { maxAge: -1 });`,
    ],
    [
      'clearing with a string 1970 expiry',
      `${HDR}export const a = () => cookies().set('session', t, { expires: new Date('1970-01-01') });`,
    ],
    [
      'a parameter as the cookie name',
      `${HDR}export const a = (tokenName) => cookies().set(tokenName, t);`,
    ],
    [
      'a client-readable expiry cookie',
      `${HDR}export const a = () => cookies().set('session_expires_at', t);`,
    ],
    [
      'an unknown spread after the flags',
      `${HDR}export const a = () => cookies().set('session', t, { httpOnly: false, ...opts });`,
    ],
  ])('does not flag %s', async (_label, code) => {
    expect(await run(code)).toEqual([]);
  });

  it('is medium for a missing httpOnly and low when only secure/sameSite are missing', async () => {
    const hdr = await run(
      `${HDR}export const a = () => cookies().set('session', t, { secure: true, sameSite: 'lax' });`,
    );
    expect(hdr[0]?.severity).toBe('medium');
    const other = await run(
      `${HDR}export const a = () => cookies().set('session', t, { httpOnly: true });`,
    );
    expect(other[0]?.severity).toBe('low');
    expect(other[0]?.message).toContain('no `secure`');
    expect(other[0]?.message).toContain('no `sameSite`');
  });

  it('works in server actions, middleware and pages', async () => {
    const action =
      "'use server';\nimport { cookies } from 'next/headers';\nexport async function signIn() { (await cookies()).set('session', t); }";
    expect(await run(action, 'app/actions.ts')).toHaveLength(1);
    const mw =
      "import { NextResponse } from 'next/server';\nexport function middleware() { const res = NextResponse.next(); res.cookies.set('auth', t); return res; }";
    expect(await run(mw, 'middleware.ts')).toHaveLength(1);
  });

  it('honours inline suppressions and severity overrides', async () => {
    const code = `${HDR}// nextaudit-ignore NA012 -- internal tool\nexport const a = () => cookies().set('session', t);`;
    expect(await run(code)).toEqual([]);
    const root = await findingsFor(
      RULE,
      {
        'package.json': PKG,
        'app/a.ts': `${HDR}export const a = () => cookies().set('session', t);`,
      },
      { rules: { NA012: 'high' } },
    );
    expect(root[0]?.severity).toBe('high');
  });
});

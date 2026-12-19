import { describe, expect, it } from 'vitest';
import { findingsFor } from '../helpers.js';

const RULE = 'NA012';
const PKG = JSON.stringify({ dependencies: { next: '15.5.29' } });
const run = (code: string, file = 'app/api/login/route.ts') =>
  findingsFor(RULE, { 'package.json': PKG, [file]: code });
const IRON = "import { getIronSession } from 'iron-session';\n";

describe('NA012 hand-built Set-Cookie headers', () => {
  it.each([
    [
      'Response headers object',
      "export const a = () => new Response('ok', { headers: { 'Set-Cookie': 'session=abc; Path=/' } });",
    ],
    [
      'lower-case header key',
      "export const a = () => new Response('ok', { headers: { 'set-cookie': 'sessionid=abc' } });",
    ],
    [
      'Headers.append',
      "export const a = () => { const h = new Headers(); h.append('Set-Cookie', 'auth_token=abc; Path=/'); return h; };",
    ],
    ['Headers.set', "export const a = (h) => h.set('Set-Cookie', 'jwt=abc; Secure');"],
    [
      'res.setHeader',
      "export default function handler(req, res) { res.setHeader('Set-Cookie', 'session=abc; Path=/'); }",
    ],
    [
      'a template literal',
      'export const a = (t) => new Response(null, { headers: { "Set-Cookie": `session=${t}; Path=/` } });',
    ],
    [
      'string concatenation',
      "export const a = (t) => new Response(null, { headers: { 'Set-Cookie': 'session=' + t + '; Path=/' } });",
    ],
    [
      'a const header value',
      "const c = 'session=abc; Path=/';\nexport const a = () => new Response(null, { headers: { 'Set-Cookie': c } });",
    ],
    [
      'an array of cookies',
      "export default function h(req, res) { res.setHeader('Set-Cookie', ['theme=dark', 'session=abc; Path=/']); }",
    ],
    [
      'HttpOnly present but Secure missing',
      "export const a = (h) => h.set('Set-Cookie', 'session=abc; HttpOnly; SameSite=Lax');",
    ],
    [
      'SameSite=None',
      "export const a = (h) => h.set('Set-Cookie', 'session=abc; HttpOnly; Secure; SameSite=None');",
    ],
    [
      'a dynamic Max-Age attribute',
      'export const a = (t, n) => new Response(null, { headers: { "Set-Cookie": `session=${t}; Path=/; Max-Age=${n}` } });',
    ],
    [
      'a dynamic Expires attribute',
      'export const a = (t, d) => new Response(null, { headers: { "Set-Cookie": `session=${t}; Path=/; Expires=${d.toUTCString()}` } });',
    ],
    [
      'SameSite=None without Partitioned',
      "export const a = (h) => h.set('Set-Cookie', 'session=x; HttpOnly; Secure; SameSite=None');",
    ],
    [
      'cookie.serialize without flags',
      "import { serialize } from 'cookie';\nexport default function h(req, res) { res.setHeader('Set-Cookie', serialize('session', t, { path: '/' })); }",
    ],
    [
      'cookie.serialize with httpOnly: false',
      "import cookie from 'cookie';\nexport default function h(req, res) { res.setHeader('Set-Cookie', cookie.serialize('auth_token', t, { httpOnly: false, secure: true, sameSite: 'lax' })); }",
    ],
    [
      'cookie.serialize with no options',
      "import { serialize } from 'cookie';\nexport const a = (t) => serialize('session', t);",
    ],
  ])('flags %s', async (_label, code) => {
    expect(await run(code)).toHaveLength(1);
  });

  it('reports every bad cookie in an array', async () => {
    const code =
      "export default function h(req, res) { res.setHeader('Set-Cookie', ['session=a', 'refresh_token=b; Path=/']); }";
    expect(await run(code)).toHaveLength(2);
  });

  it('is medium without HttpOnly and low when only Secure / SameSite are affected', async () => {
    const a = await run(
      "export const a = (h) => h.set('Set-Cookie', 'session=abc; Secure; SameSite=Lax');",
    );
    expect(a[0]?.severity).toBe('medium');
    expect(a[0]?.message).toContain('hand-built Set-Cookie');
    expect(a[0]?.message).toContain('no `HttpOnly`');
    const b = await run(
      "export const a = (h) => h.set('Set-Cookie', 'session=abc; HttpOnly; Secure');",
    );
    expect(b[0]?.severity).toBe('low');
    expect(b[0]?.message).toContain('no `SameSite`');
  });

  it.each([
    [
      'all attributes, any case',
      "export const a = (h) => h.set('Set-Cookie', 'session=abc; httponly; SECURE; samesite=lax');",
    ],
    [
      'attributes in a template',
      'export const a = (t) => new Response(null, { headers: { "Set-Cookie": `session=${t}; HttpOnly; Secure; SameSite=Strict` } });',
    ],
    [
      'attributes from an unknown expression',
      'export const a = (t, o) => new Response(null, { headers: { "Set-Cookie": `session=${t}; ${o}` } });',
    ],
    ['a non-session cookie', "export const a = (h) => h.set('Set-Cookie', 'theme=dark; Path=/');"],
    ['a CSRF cookie', "export const a = (h) => h.set('Set-Cookie', 'csrf-token=abc; Path=/');"],
    [
      'clearing with an empty value',
      "export const a = (h) => h.set('Set-Cookie', 'session=; Path=/');",
    ],
    [
      'clearing with Max-Age=0',
      "export const a = (h) => h.set('Set-Cookie', 'session=x; Max-Age=0; Path=/');",
    ],
    [
      'clearing with a 1970 expiry',
      "export const a = (h) => h.set('Set-Cookie', 'session=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT');",
    ],
    [
      'a dynamic cookie name',
      'export const a = (n) => new Response(null, { headers: { "Set-Cookie": `${n}=abc` } });',
    ],
    ['another header', "export const a = (h) => h.set('Cache-Control', 'session=abc');"],
    [
      'a request header sent with fetch',
      "export const a = () => fetch('/x', { headers: { 'Set-Cookie': 'session=x' } });",
    ],
    [
      'a request header on new Request',
      "export const a = () => new Request('/x', { headers: { 'Set-Cookie': 'session=x' } });",
    ],
    [
      'SameSite=None with Partitioned',
      "export const a = (h) => h.set('Set-Cookie', 'session=x; HttpOnly; Secure; SameSite=None; Partitioned');",
    ],
    ['Max-Age=-1', "export const a = (h) => h.set('Set-Cookie', 'session=x; Max-Age=-1');"],
    ['reading the header', "export const a = (r) => r.headers.get('set-cookie');"],
    [
      'cookie.serialize with all flags',
      "import { serialize } from 'cookie';\nexport const a = (t) => serialize('session', t, { httpOnly: true, secure: true, sameSite: 'lax' });",
    ],
    [
      'cookie.serialize clearing',
      "import { serialize } from 'cookie';\nexport const a = () => serialize('session', '', { maxAge: 0 });",
    ],
    [
      'cookie.serialize of a theme',
      "import { serialize } from 'cookie';\nexport const a = () => serialize('theme', 'dark');",
    ],
    [
      'a serialize() that is not from cookie',
      "import { serialize } from 'v8';\nexport const a = (t) => serialize('session', t);",
    ],
    ['a Map', "const m = new Map();\nexport const a = () => m.set('session', 'set-cookie');"],
  ])('does not flag %s', async (_label, code) => {
    expect(await run(code)).toEqual([]);
  });

  it('honours inline suppressions', async () => {
    const code =
      "// nextaudit-ignore NA012 -- widget\nexport const a = (h) => h.set('Set-Cookie', 'session=abc');";
    expect(await run(code)).toEqual([]);
  });

  it('does not double-report cookies().set in a file that also mentions Set-Cookie', async () => {
    const code =
      "import { cookies } from 'next/headers';\n// sends a Set-Cookie header\nexport const a = () => cookies().set('session', t);";
    expect(await run(code)).toHaveLength(1);
  });
});

describe('NA012 iron-session cookieOptions', () => {
  it.each([
    [
      'secure: false',
      `${IRON}export const o = { cookieName: 'sid', password: p, cookieOptions: { secure: false } };`,
    ],
    [
      'httpOnly: false',
      `${IRON}export const o = { cookieName: 'sid', password: p, cookieOptions: { httpOnly: false } };`,
    ],
    [
      'sameSite none',
      `${IRON}export const o = { cookieName: 'sid', password: p, cookieOptions: { sameSite: 'none' } };`,
    ],
    [
      'options held in a const',
      `${IRON}const c = { secure: false };\nexport const o = { cookieName: 'sid', password: p, cookieOptions: c };`,
    ],
  ])('flags %s', async (_label, code) => {
    const found = await run(code, 'lib/session.ts');
    expect(found).toHaveLength(1);
    expect(found[0]?.message).toContain('iron-session cookie `sid`');
  });

  it('rates httpOnly: false as medium and secure: false as low', async () => {
    const a = await run(
      `${IRON}export const o = { cookieName: 'sid', password: p, cookieOptions: { httpOnly: false } };`,
      'lib/s.ts',
    );
    expect(a[0]?.severity).toBe('medium');
    const b = await run(
      `${IRON}export const o = { cookieName: 'sid', password: p, cookieOptions: { secure: false } };`,
      'lib/s.ts',
    );
    expect(b[0]?.severity).toBe('low');
  });

  it.each([
    [
      'library defaults (no cookieOptions)',
      `${IRON}export const o = { cookieName: 'sid', password: p };`,
    ],
    [
      'secure from NODE_ENV',
      `${IRON}export const o = { cookieName: 'sid', password: p, cookieOptions: { secure: process.env.NODE_ENV === 'production' } };`,
    ],
    [
      'explicit safe flags',
      `${IRON}export const o = { cookieName: 'sid', password: p, cookieOptions: { httpOnly: true, secure: true, sameSite: 'strict' } };`,
    ],
    [
      'only ttl / maxAge',
      `${IRON}export const o = { cookieName: 'sid', password: p, ttl: 60, cookieOptions: { maxAge: 60 } };`,
    ],
    [
      'options from an import',
      `${IRON}import { c } from './c';\nexport const o = { cookieName: 'sid', password: p, cookieOptions: c };`,
    ],
    [
      'an object without password (not iron-session options)',
      `${IRON}export const o = { cookieName: 'sid', cookieOptions: { secure: false } };`,
    ],
    [
      'a file that does not use iron-session',
      "export const o = { cookieName: 'sid', password: p, cookieOptions: { secure: false } };",
    ],
  ])('does not flag %s', async (_label, code) => {
    expect(await run(code, 'lib/session.ts')).toEqual([]);
  });
});

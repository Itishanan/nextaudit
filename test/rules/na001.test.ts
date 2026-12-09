import { describe, expect, it } from 'vitest';
import { audit } from '../../src/audit.js';
import { findingsFor, fixture } from '../helpers.js';

const RULE = 'NA001';

describe('NA001 server-action-no-auth', () => {
  it('flags mutating server actions without auth in the vulnerable fixture', async () => {
    const result = await audit(fixture('vulnerable-app'));
    const findings = result.findings.filter((f) => f.ruleId === RULE);
    expect(findings.map((f) => `${f.file}:${f.line}`)).toEqual([
      'app/actions.ts:7',
      'app/actions.ts:14',
      'app/actions.ts:19',
      'app/admin/page.tsx:7',
      'app/dashboard/billing/actions.ts:11',
    ]);
    expect(findings[0]?.message).toContain('`createPost`');
    expect(findings[0]?.message).toContain('prisma.post.create()');
    expect(findings[2]?.message).toContain("fetch(…, { method: 'POST' })");
    expect(findings[3]?.message).toContain('`banUser`');
    expect(findings.every((f) => f.severity === 'high')).toBe(true);
  });

  it('reports nothing for the clean fixture (direct, imported-helper and inline checks)', async () => {
    const result = await audit(fixture('clean-app'));
    expect(result.findings.filter((f) => f.ruleId === RULE)).toEqual([]);
  });

  it('ignores read-only actions', async () => {
    const findings = await findingsFor(RULE, {
      'app/actions.ts': `'use server';
export async function getPosts() { return db.post.findMany(); }
export async function hashIt(x: string) { return createHash('sha256').update(x).digest('hex'); }`,
    });
    expect(findings).toEqual([]);
  });

  it('ignores files without a use server directive', async () => {
    const findings = await findingsFor(RULE, {
      'lib/posts.ts': `export async function createPost() { await db.post.create({ data: {} }); }`,
    });
    expect(findings).toEqual([]);
  });

  it('detects Drizzle, Supabase, raw SQL, Firebase and fs writes', async () => {
    const findings = await findingsFor(RULE, {
      'app/actions.ts': `'use server';
export async function a() { await db.insert(users).values({ name: 'x' }); }
export async function b() { await supabase.from('posts').update({ title: 'x' }).eq('id', 1); }
export async function c(id: string) { await sql\`DELETE FROM posts WHERE id = \${id}\`; }
export async function d() { await addDoc(collection(db, 'posts'), {}); }
export async function e() { await pool.query('UPDATE users SET admin = true'); }
export async function f() { await writeFile('/tmp/x', 'y'); }`,
    });
    expect(findings.map((f) => f.line)).toEqual([2, 3, 4, 5, 6, 7]);
  });

  it('accepts common auth helpers and wildcard names', async () => {
    const findings = await findingsFor(RULE, {
      'app/actions.ts': `'use server';
export async function a() { const s = await getServerSession(authOptions); await db.post.create({}); }
export async function b() { const u = await currentUser(); await db.post.create({}); }
export async function c() { await verifySession(); await db.post.create({}); }
export async function d() { const { userId } = await auth(); await db.post.create({}); }
export async function e() { (await auth()).protect(); await db.post.create({}); }
export async function f() { const { data } = await supabase.auth.getUser(); await db.post.create({}); }`,
    });
    expect(findings).toEqual([]);
  });

  it('follows local helper functions that check auth', async () => {
    const findings = await findingsFor(RULE, {
      'app/actions.ts': `'use server';
async function getMember(orgId: string) { const s = await auth(); return s?.user; }
async function requireMember(orgId: string) { const m = await getMember(orgId); if (!m) throw new Error(); return m; }
export async function rename(orgId: string) { await requireMember(orgId); await db.org.update({}); }`,
    });
    expect(findings).toEqual([]);
  });

  it('follows imported helpers across files, including re-exports with aliases', async () => {
    const findings = await findingsFor(RULE, {
      'src/lib/session.ts': `import { cookies } from 'next/headers';
async function loadMember() { return verifyJwt((await cookies()).get('t')?.value); }
export { loadMember as getMember };`,
      'src/app/actions.ts': `'use server';
import { getMember } from '../lib/session';
export async function rename() { await getMember(); await db.org.update({}); }`,
    });
    expect(findings).toEqual([]);
  });

  it('treats wrapped actions (next-safe-action, custom wrappers) as authenticated when the wrapper is known', async () => {
    const findings = await findingsFor(RULE, {
      'app/actions.ts': `'use server';
export const rename = withAuth(async (user, name: string) => { await db.org.update({}); });`,
    });
    expect(findings).toEqual([]);
  });

  it('reports unknown wrappers that contain a mutation', async () => {
    const findings = await findingsFor(RULE, {
      'app/actions.ts': `'use server';
export const rename = actionClient.action(async ({ parsedInput }) => { await db.org.update({}); });`,
    });
    expect(findings).toHaveLength(1);
  });

  it('supports custom auth functions from config', async () => {
    const files = {
      'app/actions.ts': `'use server';
export async function rename() { await assertOrgAdmin(); await db.org.update({}); }`,
    };
    expect(await findingsFor(RULE, files)).toHaveLength(1);
    expect(await findingsFor(RULE, files, { authFunctions: ['assertOrg*'] })).toEqual([]);
  });

  it('skips public actions and supports custom publicActions', async () => {
    const files = {
      'app/actions.ts': `'use server';
export async function login(fd: FormData) { await db.loginAttempt.create({}); }
export async function joinBeta(fd: FormData) { await db.beta.create({}); }`,
    };
    expect(await findingsFor(RULE, files)).toHaveLength(1);
    expect(await findingsFor(RULE, files, { publicActions: ['joinBeta'] })).toEqual([]);
  });

  it('handles `export { a as b }` and default exports', async () => {
    const findings = await findingsFor(RULE, {
      'app/actions.js': `'use server';
async function remove(id) { await db.post.delete({ where: { id } }); }
export { remove as removePost };
export default async function archive(id) { await db.post.update({ where: { id } }); }`,
    });
    expect(findings.map((f) => f.message)).toEqual([
      expect.stringContaining('`removePost`'),
      expect.stringContaining('`archive`'),
    ]);
  });

  it('does not treat cookie / search param deletes as data mutations', async () => {
    const findings = await findingsFor(RULE, {
      'app/actions.ts': `'use server';
import { cookies } from 'next/headers';
export async function dismissBanner() { (await cookies()).delete('banner'); }
export async function clear(url: URL) { url.searchParams.delete('q'); }`,
    });
    expect(findings).toEqual([]);
  });

  it('respects inline suppressions', async () => {
    const findings = await findingsFor(RULE, {
      'app/actions.ts': `'use server';
// nextaudit-ignore NA001 -- protected by the webhook signature check below
export async function webhook() { await db.event.create({}); }`,
    });
    expect(findings).toEqual([]);
  });
});

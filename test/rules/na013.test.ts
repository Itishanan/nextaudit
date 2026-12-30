import { describe, expect, it } from 'vitest';
import { audit } from '../../src/audit.js';
import { findingsFor, fixture } from '../helpers.js';

const RULE = 'NA013';
const PKG = JSON.stringify({ dependencies: { next: '15.5.29' } });
const check = (
  source: string,
  file = 'pages/admin/users.tsx',
  extra: Record<string, string> = {},
) => findingsFor(RULE, { 'package.json': PKG, [file]: source, ...extra });

describe('NA013 ssr-props-no-auth', () => {
  it('flags the vulnerable fixture and not the clean one', async () => {
    const bad = await audit(fixture('vulnerable-app'));
    const found = bad.findings.filter((f) => f.ruleId === RULE);
    expect(found.map((f) => `${f.severity} ${f.file}`)).toEqual([
      'high pages/admin/users.tsx',
      'high pages/profile.tsx',
    ]);
    expect(found[0]?.message).toContain('prisma.user.findMany()');
    expect(found[1]?.message).toContain('`passwordHash`');
    const good = await audit(fixture('clean-app'));
    expect(good.findings.filter((f) => f.ruleId === RULE)).toEqual([]);
  });

  describe('missing auth on sensitive routes', () => {
    it.each([
      [
        'function declaration',
        'export async function getServerSideProps() {\n  const rows = await db.order.findMany();\n  return { props: { rows } };\n}',
      ],
      [
        'arrow function with a type annotation',
        'export const getServerSideProps: GetServerSideProps = async () => ({ props: { rows: await prisma.invoice.findMany() } });',
      ],
      [
        'export specifier',
        'const getServerSideProps = async () => ({ props: { u: await prisma.user.findFirst() } });\nexport { getServerSideProps };',
      ],
      [
        'sequelize read',
        'export async function getServerSideProps() {\n  return { props: { rows: await Order.findAll() } };\n}',
      ],
      [
        'supabase read',
        "export async function getServerSideProps() {\n  const { data } = await supabase.from('orders').select('*');\n  return { props: { data } };\n}",
      ],
      [
        'firestore read',
        'export async function getServerSideProps() {\n  const snap = await getDocs(col);\n  return { props: { n: snap.size } };\n}',
      ],
    ])('flags %s', async (_name, source) => {
      const found = await check(source, 'pages/dashboard/index.tsx');
      expect(found).toHaveLength(1);
      expect(found[0]?.severity).toBe('high');
      expect(found[0]?.message).toContain('`/dashboard`');
    });

    it.each([
      'pages/admin/[id].tsx',
      'src/pages/account/settings.tsx',
      'pages/billing.tsx',
      'pages/orders/[...slug].tsx',
    ])('treats %s as sensitive', async (file) => {
      const found = await check(
        'export async function getServerSideProps() {\n  return { props: { r: await prisma.thing.findMany() } };\n}',
        file,
      );
      expect(found).toHaveLength(1);
    });

    it('does not flag public routes', async () => {
      const found = await check(
        'export async function getServerSideProps() {\n  return { props: { r: await prisma.post.findMany() } };\n}',
        'pages/blog/index.tsx',
      );
      expect(found).toEqual([]);
    });

    it('does not flag sensitive routes that never read data', async () => {
      const found = await check(
        'export async function getServerSideProps() {\n  return { props: { now: Date.now() } };\n}',
      );
      expect(found).toEqual([]);
    });

    it('does not flag API routes, _app files or App Router pages', async () => {
      const source =
        'export async function getServerSideProps() {\n  return { props: { r: await prisma.user.findMany() } };\n}';
      expect(await check(source, 'pages/api/admin/x.ts')).toEqual([]);
      expect(await check(source, 'pages/admin/_helpers.tsx')).toEqual([]);
      expect(await check(source, 'app/admin/page.tsx')).toEqual([]);
    });

    it('does not flag cookies().get style non-data receivers', async () => {
      const found = await check(
        "export async function getServerSideProps({ query }) {\n  const v = query.get('x');\n  return { props: { v } };\n}",
      );
      expect(found).toEqual([]);
    });
  });

  describe('recognises auth', () => {
    it.each([
      [
        'getServerSession',
        'export async function getServerSideProps(ctx) {\n  const session = await getServerSession(ctx.req, ctx.res, opts);\n  if (!session) return { redirect: { destination: "/login", permanent: false } };\n  return { props: { rows: await prisma.order.findMany() } };\n}',
      ],
      [
        'withPageAuthRequired wrapper',
        'export const getServerSideProps = withPageAuthRequired({ async getServerSideProps() {\n  return { props: { rows: await prisma.order.findMany() } };\n} });',
      ],
      [
        'iron-session wrapper',
        'export const getServerSideProps = withIronSessionSsr(async ({ req }) => {\n  return { props: { rows: await prisma.order.findMany({ where: { u: req.session.user.id } }) } };\n}, opts);',
      ],
      [
        'req.session read',
        'export async function getServerSideProps({ req }) {\n  if (!req.session.user) return { notFound: true };\n  return { props: { rows: await prisma.order.findMany() } };\n}',
      ],
      [
        'configured auth function',
        'export async function getServerSideProps(ctx) {\n  await myGuard(ctx);\n  return { props: { rows: await prisma.order.findMany() } };\n}',
      ],
    ])('accepts %s', async (_name, source) => {
      const found = await findingsFor(
        RULE,
        { 'package.json': PKG, 'pages/dashboard.tsx': source },
        { authFunctions: ['myGuard', 'getServerSession', 'withPageAuthRequired'] },
      );
      expect(found).toEqual([]);
    });

    it('follows imported auth helpers', async () => {
      const found = await check(
        "import { requireStaff } from '@/lib/guard';\nexport async function getServerSideProps(ctx) {\n  await requireStaff(ctx);\n  return { props: { rows: await prisma.order.findMany() } };\n}",
        'pages/admin/index.tsx',
        {
          'lib/guard.ts':
            "import { getServerSession } from 'next-auth';\nexport async function requireStaff(ctx) { return getServerSession(ctx.req, ctx.res, {}); }",
        },
      );
      expect(found).toEqual([]);
    });
  });

  describe('sensitive props', () => {
    it.each([
      ['a password hash key', 'props: { passwordHash: user.passwordHash }', 'passwordHash'],
      ['shorthand', 'props: { apiKey }', 'apiKey'],
      [
        'a nested field read',
        'props: { user: { id: user.id, token: 1, refreshToken: user.refreshToken } }',
        'refreshToken',
      ],
      ['spread member', 'props: JSON.parse(JSON.stringify({ secret: row.secret }))', 'secret'],
      ['a member read in an array', 'props: { list: [user.refresh_token] }', 'refresh_token'],
    ])('flags %s even on a public route', async (_name, props, name) => {
      const found = await check(
        `export async function getServerSideProps() {\n  const user = await load();\n  return { ${props} };\n}`,
        'pages/index.tsx',
      );
      expect(found).toHaveLength(1);
      expect(found[0]?.message).toContain(`\`${name}\``);
    });

    it('flags leaked fields even when auth is checked', async () => {
      const found = await check(
        'export async function getServerSideProps(ctx) {\n  const session = await getServerSession(ctx.req, ctx.res, o);\n  const user = await prisma.user.findUnique({ where: { id: session.id } });\n  return { props: { user: { name: user.name, password: user.password } } };\n}',
        'pages/profile.tsx',
      );
      expect(found).toHaveLength(1);
      expect(found[0]?.message).toContain('`password`');
    });

    it.each([
      ['password: undefined', 'props: { user: { name: u.name, password: undefined } }'],
      ['password: null', 'props: { user: { name: u.name, password: null } }'],
      ['!!user.password', 'props: { hasPassword: !!u.password }'],
      ['comparison', 'props: { same: u.password === other }'],
      ['Boolean()', 'props: { hasKey: Boolean(u.apiKey) }'],
      ['a safe rest object', 'props: { user: rest }'],
    ])('does not flag %s', async (_name, props) => {
      const found = await check(
        `export async function getServerSideProps() {\n  const u = await load();\n  const { password, ...rest } = u;\n  return { ${props} };\n}`,
        'pages/index.tsx',
      );
      expect(found).toEqual([]);
    });
  });

  describe('low-noise cases', () => {
    const gssp = (body: string) =>
      `export async function getServerSideProps() {\n  const user = await load();\n  ${body}\n}`;

    it.each([
      ['public profile page', 'pages/profile/[username].tsx'],
      ['a dynamic segment named like a sensitive page', 'pages/[admin].tsx'],
      ['login page under /account', 'pages/account/login.tsx'],
      ['signup page under /admin', 'pages/admin/signup.tsx'],
    ])('does not flag a %s', async (_name, file) => {
      const found = await check(
        'export async function getServerSideProps() {\n  return { props: { u: await prisma.user.findUnique({ where: {} }) } };\n}',
        file,
      );
      expect(found).toEqual([]);
    });

    it.each([
      ['a Stripe client secret', 'return { props: { clientSecret: intent.client_secret } };'],
      ['a NEXT_PUBLIC value', 'return { props: { apiKey: process.env.NEXT_PUBLIC_MAPS_KEY } };'],
      ['an empty placeholder', "return { props: { form: { password: '' } } };"],
      ['a label map', "return { props: { errors: { password: 'Required' } } };"],
      ['password.length', 'return { props: { n: user.password.length } };'],
      ['a ternary test', 'return { props: { has: user.password ? true : false } };'],
      ['bcrypt.compare', 'return { props: { ok: bcrypt.compare(input, user.password) } };'],
      ['void 0', 'return { props: { user: { password: void 0 } } };'],
      ['lodash groupBy', 'return { props: { g: _.groupBy(list, "k") } };'],
    ])('does not flag %s', async (_name, body) => {
      const found = await check(gssp(body), 'pages/admin/index.tsx');
      expect(found).toEqual([]);
    });

    it.each([
      ['a || fallback', 'return { props: { p: user.password || "x" } };'],
      ['string concatenation', 'return { props: { p: user.password + "" } };'],
      ['a ternary branch', 'return ok ? { props: { p: user.passwordHash } } : { notFound: true };'],
      ['a local props object', 'const props = { p: user.passwordHash };\n  return { props };'],
      ['spread of a member', 'return { props: { ...{ secret: user.secret } } };'],
    ])('flags %s', async (_name, body) => {
      const found = await check(gssp(body), 'pages/index.tsx');
      expect(found).toHaveLength(1);
    });

    it('ignores props returned from nested callbacks', async () => {
      const found = await check(
        gssp(
          'const rows = list.map((r) => ({ props: { password: r.password } }));\n  return { props: { n: rows.length } };',
        ),
        'pages/index.tsx',
      );
      expect(found).toEqual([]);
    });

    it('finds the leak inside an SSR wrapper', async () => {
      const found = await check(
        'export const getServerSideProps = withIronSessionSsr(async ({ req }) => {\n  return { props: { passwordHash: req.session.user.passwordHash } };\n}, opts);',
        'pages/index.tsx',
      );
      expect(found).toHaveLength(1);
    });

    it('detects Mongoose and Drizzle reads', async () => {
      const mongoose = await check(
        'export async function getServerSideProps() {\n  return { props: { u: await User.find({}) } };\n}',
        'pages/admin/index.tsx',
      );
      expect(mongoose).toHaveLength(1);
      const drizzle = await check(
        'export async function getServerSideProps() {\n  return { props: { u: await db.query.users.findMany() } };\n}',
        'pages/admin/index.tsx',
      );
      expect(drizzle).toHaveLength(1);
    });

    it('does not follow re-exports from other modules', async () => {
      const found = await check(
        "export { getServerSideProps } from './shared';",
        'pages/admin/index.tsx',
      );
      expect(found).toEqual([]);
    });
  });

  it('can be switched off in the config', async () => {
    const found = await findingsFor(
      RULE,
      {
        'package.json': PKG,
        'pages/admin/index.tsx':
          'export async function getServerSideProps() {\n  return { props: { r: await prisma.user.findMany() } };\n}',
      },
      { rules: { NA013: 'off' } },
    );
    expect(found).toEqual([]);
  });

  it('can be suppressed inline', async () => {
    const found = await check(
      '// nextaudit-ignore NA013 -- behind basic auth at the proxy\nexport async function getServerSideProps() {\n  return { props: { r: await prisma.user.findMany() } };\n}',
    );
    expect(found).toEqual([]);
  });
});

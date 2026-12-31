import { describe, expect, it } from 'vitest';
import { audit } from '../../src/audit.js';
import { findingsFor, fixture } from '../helpers.js';

const RULE = 'NA014';
const PKG = JSON.stringify({ dependencies: { next: '15.5.29' } });
const check = (source: string, file = 'pages/api/posts.ts', extra: Record<string, string> = {}) =>
  findingsFor(RULE, { 'package.json': PKG, [file]: source, ...extra });

const IMPORT = "import { getServerSession } from 'next-auth';\n";

describe('NA014 api-method-auth-gap', () => {
  it('flags the vulnerable fixture and not the clean one', async () => {
    const bad = await audit(fixture('vulnerable-app'));
    const found = bad.findings.filter((f) => f.ruleId === RULE);
    expect(found.map((f) => `${f.severity} ${f.file}`)).toEqual(['high pages/api/notes.ts']);
    expect(found[0]?.message).toContain('GET');
    expect(found[0]?.message).toContain('POST');
    const good = await audit(fixture('clean-app'));
    expect(good.findings.filter((f) => f.ruleId === RULE)).toEqual([]);
  });

  describe('flags an unauthenticated write next to an authenticated read', () => {
    it.each([
      [
        'switch',
        `${IMPORT}export default async function handler(req, res) {
  switch (req.method) {
    case 'GET': {
      const session = await getServerSession(req, res);
      if (!session) return res.status(401).end();
      return res.json(await prisma.post.findMany());
    }
    case 'POST':
      return res.json(await prisma.post.create({ data: req.body }));
    default:
      return res.status(405).end();
  }
}`,
      ],
      [
        'if chain',
        `${IMPORT}export default async function handler(req, res) {
  if (req.method === 'GET') {
    const session = await getServerSession(req, res);
    if (!session) return res.status(401).end();
    return res.json(await prisma.post.findMany());
  }
  if (req.method === 'DELETE') {
    await prisma.post.delete({ where: { id: req.query.id } });
    return res.status(204).end();
  }
}`,
      ],
      [
        'array includes',
        `${IMPORT}export default async function handler(req, res) {
  if (req.method === 'GET') {
    await getServerSession(req, res);
    return res.json([]);
  }
  if (['PUT', 'PATCH'].includes(req.method)) {
    await db.post.update({ where: { id: 1 }, data: req.body });
    return res.end();
  }
}`,
      ],
      [
        'destructured method and wrapper',
        `${IMPORT}const handler = async (req, res) => {
  const { method } = req;
  if (method === 'GET') {
    await getServerSession(req, res);
    return res.json([]);
  }
  if (method === 'POST') {
    await prisma.post.create({ data: req.body });
    return res.end();
  }
};
export default withLogging(handler);`,
      ],
    ])('%s', async (_name, source) => {
      const found = await check(source);
      expect(found).toHaveLength(1);
      expect(found[0]?.severity).toBe('high');
      expect(found[0]?.message).toContain('`/api/posts`');
    });

    it('reports each unprotected write branch', async () => {
      const found = await check(`${IMPORT}export default async function handler(req, res) {
  switch (req.method) {
    case 'GET':
      await getServerSession(req, res);
      return res.json([]);
    case 'POST':
      await prisma.post.create({ data: req.body });
      return res.end();
    case 'DELETE':
      await prisma.post.deleteMany();
      return res.end();
  }
}`);
      expect(found.map((f) => f.line)).toEqual([7, 10]);
    });

    it('is not fooled by auth that only runs after the method branches', async () => {
      const found = await check(`${IMPORT}export default async function handler(req, res) {
  if (req.method === 'GET') { await getServerSession(req, res); return res.json([]); }
  if (req.method === 'POST') { await prisma.post.create({ data: req.body }); return res.end(); }
  await getServerSession(req, res);
}`);
      expect(found).toHaveLength(1);
    });

    it('reports a nested duplicate method check once, and keeps a mixed default fall-through', async () => {
      const nested = await check(`${IMPORT}export default async function handler(req, res) {
  if (req.method === 'GET') { await getServerSession(req, res); return res.end(); }
  if (req.method === 'POST') {
    if (req.method === 'POST') { await prisma.post.create({ data: {} }); }
    return res.end();
  }
}`);
      expect(nested).toHaveLength(1);
      const fallthrough = await check(`${IMPORT}export default async function handler(req, res) {
  switch (req.method) {
    case 'GET':
      await getServerSession(req, res);
      return res.end();
    case 'POST':
    default:
      await prisma.post.create({ data: req.body });
      return res.end();
  }
}`);
      expect(fallthrough).toHaveLength(1);
    });

    it('still flags an unauthenticated logging wrapper', async () => {
      const found = await check(`${IMPORT}export default withLogging(async (req, res) => {
  if (req.method === 'GET') { await getServerSession(req, res); return res.end(); }
  if (req.method === 'POST') { await prisma.post.create({ data: req.body }); return res.end(); }
});`);
      expect(found).toHaveLength(1);
    });

    it('handles fall-through cases', async () => {
      const found = await check(`${IMPORT}export default async function handler(req, res) {
  switch (req.method) {
    case 'GET':
      await getServerSession(req, res);
      return res.json([]);
    case 'PUT':
    case 'PATCH':
      await prisma.post.update({ where: { id: 1 }, data: req.body });
      return res.end();
  }
}`);
      expect(found).toHaveLength(1);
      expect(found[0]?.message).toContain('PUT/PATCH');
    });

    it('works under src/pages', async () => {
      const found = await check(
        `${IMPORT}export default async function handler(req, res) {
  if (req.method === 'GET') { await getServerSession(req, res); return res.end(); }
  if (req.method === 'POST') { await prisma.post.create({ data: req.body }); return res.end(); }
}`,
        'src/pages/api/posts.ts',
      );
      expect(found).toHaveLength(1);
    });
  });

  describe('does not flag', () => {
    it.each([
      [
        'auth before the method branches',
        `${IMPORT}export default async function handler(req, res) {
  const session = await getServerSession(req, res);
  if (!session) return res.status(401).end();
  if (req.method === 'GET') return res.json(await prisma.post.findMany());
  if (req.method === 'POST') return res.json(await prisma.post.create({ data: req.body }));
}`,
      ],
      [
        'auth in every write branch',
        `${IMPORT}export default async function handler(req, res) {
  switch (req.method) {
    case 'GET':
      await getServerSession(req, res);
      return res.json([]);
    case 'POST':
      await getServerSession(req, res);
      return res.json(await prisma.post.create({ data: req.body }));
  }
}`,
      ],
      [
        'a wrapper that authenticates',
        `import { withApiAuthRequired } from '@auth0/nextjs-auth0';
export default withApiAuthRequired(async function handler(req, res) {
  if (req.method === 'GET') return res.json([]);
  if (req.method === 'POST') return res.json(await prisma.post.create({ data: req.body }));
});`,
      ],
      [
        'no branch checks auth (not an inconsistency)',
        `export default async function handler(req, res) {
  if (req.method === 'GET') return res.json(await prisma.post.findMany());
  if (req.method === 'POST') return res.json(await prisma.post.create({ data: req.body }));
}`,
      ],
      [
        'an unauthenticated branch that only reads',
        `${IMPORT}export default async function handler(req, res) {
  if (req.method === 'GET') return res.json(await prisma.post.findMany());
  if (req.method === 'POST') {
    await getServerSession(req, res);
    return res.json(await prisma.post.create({ data: req.body }));
  }
  if (req.method === 'DELETE') return res.status(405).end();
}`,
      ],
      [
        'a safe-method branch that mutates only in an authed method',
        `${IMPORT}export default async function handler(req, res) {
  if (req.method === 'OPTIONS') return res.status(204).end();
  if (req.method === 'POST') {
    await getServerSession(req, res);
    await prisma.post.create({ data: req.body });
    return res.end();
  }
}`,
      ],
      [
        'a method guard with a local helper that authenticates',
        `${IMPORT}async function requireUser(req, res) { return getServerSession(req, res); }
export default async function handler(req, res) {
  await requireUser(req, res);
  if (req.method === 'GET') return res.json([]);
  if (req.method === 'POST') return res.json(await prisma.post.create({ data: req.body }));
}`,
      ],
    ])('%s', async (_name, source) => {
      expect(await check(source)).toEqual([]);
    });

    it('public-by-design routes (signup, login, webhooks)', async () => {
      const source = `${IMPORT}export default async function handler(req, res) {
  if (req.method === 'GET') { await getServerSession(req, res); return res.json({}); }
  if (req.method === 'POST') { await prisma.user.create({ data: req.body }); return res.end(); }
}`;
      expect(await check(source, 'pages/api/signup.ts')).toEqual([]);
      expect(await check(source, 'pages/api/webhooks/stripe.ts')).toEqual([]);
    });

    it('a write branch that rejects with 401 / 403 before writing', async () => {
      const found = await check(`${IMPORT}export default async function handler(req, res) {
  if (req.method === 'GET') { await getServerSession(req, res); return res.json([]); }
  if (req.method === 'POST') {
    if (req.headers['x-api-key'] !== process.env.API_KEY) return res.status(401).end();
    await prisma.order.update({ where: { id: 1 }, data: {} });
    return res.end();
  }
}`);
      expect(found).toEqual([]);
    });

    it('ignores private helper files under pages/api', async () => {
      const found = await check(
        `${IMPORT}export default async function handler(req, res) {
  if (req.method === 'GET') { await getServerSession(req, res); return res.end(); }
  if (req.method === 'POST') { await prisma.post.create({ data: req.body }); return res.end(); }
}`,
        'pages/api/_helpers/posts.ts',
      );
      expect(found).toEqual([]);
    });

    it('does not report files outside pages/api', async () => {
      const found = await check(
        `${IMPORT}export default async function handler(req, res) {
  if (req.method === 'GET') { await getServerSession(req, res); return res.end(); }
  if (req.method === 'POST') { await prisma.post.create({ data: req.body }); return res.end(); }
}`,
        'pages/posts.ts',
      );
      expect(found).toEqual([]);
    });
  });

  it('honours inline suppressions and configured auth functions', async () => {
    const source = `export default async function handler(req, res) {
  if (req.method === 'GET') { await requireStaff(req); return res.end(); }
  if (req.method === 'POST') { await prisma.post.create({ data: req.body }); return res.end(); }
}`;
    expect(await check(source)).toEqual([]); // requireStaff is not a known auth name
    const withConfig = await findingsFor(
      RULE,
      { 'package.json': PKG, 'pages/api/posts.ts': source },
      { authFunctions: ['requireStaff'] },
    );
    expect(withConfig).toHaveLength(1);
    const suppressed = await check(
      source.replace(
        "  if (req.method === 'POST')",
        "  // nextaudit-ignore NA014 -- guarded by the API gateway\n  if (req.method === 'POST')",
      ),
      'pages/api/posts.ts',
    );
    expect(suppressed).toEqual([]);
  });
});

import { describe, expect, it } from 'vitest';
import { findingsFor } from '../helpers.js';

const RULE = 'NA014';
const PKG = JSON.stringify({ dependencies: { next: '15.5.29', 'next-connect': '1.0.0' } });
const check = (source: string, file = 'pages/api/posts.ts', config = {}) =>
  findingsFor(RULE, { 'package.json': PKG, [file]: source }, config);

const HEAD = `import { createRouter } from 'next-connect';
import { getServerSession } from 'next-auth';
`;

describe('NA014 next-connect routers', () => {
  describe('flags an unauthenticated write next to an authenticated read', () => {
    it.each([
      [
        'v1 router with per-route auth',
        `${HEAD}const router = createRouter();
router
  .get(async (req, res) => {
    const session = await getServerSession(req, res);
    if (!session) return res.status(401).end();
    res.json(await prisma.post.findMany());
  })
  .post(async (req, res) => {
    res.json(await prisma.post.create({ data: req.body }));
  });
export default router.handler();`,
      ],
      [
        'v0 chain exported directly',
        `import nc from 'next-connect';
import { getServerSession } from 'next-auth';
export default nc()
  .get(async (req, res) => {
    await getServerSession(req, res);
    res.json([]);
  })
  .delete(async (req, res) => {
    await prisma.post.delete({ where: { id: req.query.id } });
    res.end();
  });`,
      ],
      [
        'statements added after the declaration',
        `${HEAD}const router = createRouter();
router.get(async (req, res) => { await getServerSession(req, res); res.json([]); });
router.put(async (req, res) => { await prisma.post.update({ where: { id: 1 }, data: req.body }); res.end(); });
export default router.handler({ onError: (err, req, res) => res.status(500).end() });`,
      ],
      [
        'auth middleware registered after the write',
        `${HEAD}import { requireAuth } from 'next-auth';
const router = createRouter();
router.post(async (req, res) => { await prisma.post.create({ data: req.body }); res.end(); });
router.use(requireAuth);
router.get((req, res) => res.json([]));
export default router.handler();`,
      ],
      [
        'named handler and auth in route arguments',
        `${HEAD}import { requireAuth } from 'next-auth';
async function create(req, res) { await prisma.post.create({ data: req.body }); res.end(); }
const router = createRouter();
router.get(requireAuth, (req, res) => res.json([]));
router.post(create);
export default router.handler();`,
      ],
      [
        '.all() handler',
        `${HEAD}const router = createRouter();
router.get(async (req, res) => { await getServerSession(req, res); res.json([]); });
router.all(async (req, res) => { await prisma.post.deleteMany(); res.end(); });
export default router.handler();`,
      ],
    ])('%s', async (_name, source) => {
      const found = await check(source);
      expect(found).toHaveLength(1);
      expect(found[0]?.severity).toBe('high');
      expect(found[0]?.message).toContain('/api/posts');
    });
  });

  it('names the unprotected method in the message', async () => {
    const [finding] = await check(`${HEAD}const router = createRouter();
router.get(async (req, res) => { await getServerSession(req, res); res.json([]); });
router.patch(async (req, res) => { await prisma.post.update({ data: req.body }); res.end(); });
export default router.handler();`);
    expect(finding?.message).toContain('checks the session for GET');
    expect(finding?.message).toContain('PATCH');
    expect(finding?.line).toBe(5);
  });

  describe('stays quiet', () => {
    it.each([
      [
        'router-wide auth before every handler',
        `${HEAD}import { requireAuth } from 'next-auth';
const router = createRouter();
router.use(requireAuth);
router.get((req, res) => res.json([]));
router.post(async (req, res) => { await prisma.post.create({ data: req.body }); res.end(); });
export default router.handler();`,
      ],
      [
        'router-wide inline auth middleware',
        `${HEAD}const router = createRouter();
router.use(async (req, res, next) => { const s = await getServerSession(req, res); if (!s) return res.status(401).end(); await next(); });
router.post(async (req, res) => { await prisma.post.create({ data: req.body }); res.end(); });
export default router.handler();`,
      ],
      [
        'a 401 guard before the write',
        `${HEAD}const router = createRouter();
router.get(async (req, res) => { await getServerSession(req, res); res.json([]); });
router.post(async (req, res) => {
  if (!req.headers.authorization) return res.status(401).end();
  await prisma.post.create({ data: req.body });
  res.end();
});
export default router.handler();`,
      ],
      [
        'route-level auth middleware on the write',
        `${HEAD}import { requireAuth } from 'next-auth';
const router = createRouter();
router.get(requireAuth, (req, res) => res.json([]));
router.post(requireAuth, async (req, res) => { await prisma.post.create({ data: req.body }); res.end(); });
export default router.handler();`,
      ],
      [
        'no route authenticates (not a method gap)',
        `${HEAD}const router = createRouter();
router.get((req, res) => res.json([]));
router.post(async (req, res) => { await prisma.post.create({ data: req.body }); res.end(); });
export default router.handler();`,
      ],
      [
        'an unauthenticated read next to an authenticated write',
        `${HEAD}const router = createRouter();
router.get((req, res) => res.json([]));
router.post(async (req, res) => { await getServerSession(req, res); await prisma.post.create({ data: req.body }); res.end(); });
export default router.handler();`,
      ],
      [
        'the whole router wrapped in an auth helper',
        `${HEAD}import { withAuth } from 'next-auth';
const router = createRouter();
router.get((req, res) => res.json([]));
router.post(async (req, res) => { await prisma.post.create({ data: req.body }); res.end(); });
export default withAuth(router.handler());`,
      ],
    ])('%s', async (_name, source) => {
      expect(await check(source)).toEqual([]);
    });

    it('ignores public routes such as login', async () => {
      const source = `${HEAD}const router = createRouter();
router.get(async (req, res) => { await getServerSession(req, res); res.json([]); });
router.post(async (req, res) => { await prisma.user.create({ data: req.body }); res.end(); });
export default router.handler();`;
      expect(await check(source, 'pages/api/signup.ts')).toEqual([]);
    });

    it('ignores routers that are not from next-connect', async () => {
      const source = `import { createRouter } from './my-router';
import { getServerSession } from 'next-auth';
const router = createRouter();
router.get(async (req, res) => { await getServerSession(req, res); res.json([]); });
router.post(async (req, res) => { await prisma.post.create({ data: req.body }); res.end(); });
export default router.handler();`;
      expect(await check(source)).toEqual([]);
    });

    it('does not look inside handlers it cannot resolve', async () => {
      const source = `${HEAD}import { createPost } from '../../lib/posts';
const router = createRouter();
router.get(async (req, res) => { await getServerSession(req, res); res.json([]); });
router.post(createPost);
export default router.handler();`;
      expect(await check(source)).toEqual([]);
    });
  });

  it('honours configured auth functions and inline suppressions', async () => {
    const source = `${HEAD}const router = createRouter();
router.get(requireStaff, (req, res) => res.json([]));
router.post(async (req, res) => { await prisma.post.create({ data: req.body }); res.end(); });
export default router.handler();`;
    expect(await check(source)).toEqual([]); // requireStaff is not a known auth name
    expect(
      await check(source, 'pages/api/posts.ts', { authFunctions: ['requireStaff'] }),
    ).toHaveLength(1);
    const suppressed = source.replace(
      'router.post(',
      '// nextaudit-ignore NA014 -- guarded by the API gateway\nrouter.post(',
    );
    expect(
      await check(suppressed, 'pages/api/posts.ts', { authFunctions: ['requireStaff'] }),
    ).toEqual([]);
  });

  describe('review follow-ups', () => {
    const write =
      'async (req, res) => { await prisma.post.create({ data: req.body }); res.end(); }';
    const read = 'async (req, res) => { await getServerSession(req, res); res.json([]); }';

    it.each([
      [
        '.all(auth) as middleware',
        `${HEAD}import { requireAuth } from 'next-auth';\nconst router = createRouter();\nrouter.get((q, r) => r.json([]));\nrouter.all(requireAuth);\nrouter.post(${write});\nexport default router.handler();`,
      ],
      [
        'chained .all(auth)',
        `${HEAD}import { requireAuth } from 'next-auth';\nconst router = createRouter();\nrouter.all(requireAuth).post(${write});\nexport default router.handler();`,
      ],
      [
        'array of guards',
        `${HEAD}import { requireAuth } from 'next-auth';\nconst router = createRouter();\nrouter.get(${read});\nrouter.post([requireAuth], ${write});\nexport default router.handler();`,
      ],
      [
        'conditional registration is not guessed at',
        `${HEAD}import { requireAuth } from 'next-auth';\nconst router = createRouter();\nif (process.env.PROTECT) { router.use(requireAuth); }\nrouter.get(${read});\nrouter.post(${write});\nexport default router.handler();`,
      ],
      [
        'router passed through a helper function',
        `${HEAD}const router = createRouter();\nfunction setup() { router.use(requireAuth); }\nrouter.get(${read});\nrouter.post(${write});\nexport default router.handler();`,
      ],
      [
        'require-style import with auth',
        `const { createRouter } = require('next-connect');\nconst { getServerSession } = require('next-auth');\nconst router = createRouter();\nrouter.use(getServerSession);\nrouter.post(${write});\nmodule.exports = router.handler();`,
      ],
      [
        'next-connect only mentioned in a comment',
        `// migrated from next-connect\nexport default async function handler(req, res) { res.end(); }`,
      ],
    ])('stays quiet: %s', async (_n, source) => {
      expect(await check(source)).toEqual([]);
    });

    it('reports a chained registration on its own line so suppressions work', async () => {
      const source = `${HEAD}export default createRouter()\n  .get(${read})\n  .post(${write})\n  .handler();`;
      const [finding] = await check(source);
      expect(finding?.line).toBe(5);
      const suppressed = source.replace(
        '  .post(',
        '  // nextaudit-ignore NA014 -- gateway\n  .post(',
      );
      expect(await check(suppressed)).toEqual([]);
    });

    it('flags a write behind an unknown imported middleware (add it to authFunctions)', async () => {
      const source = `${HEAD}import { protect2 } from '../../lib/guards';\nconst router = createRouter();\nrouter.get(${read});\nrouter.post(protect2, ${write});\nexport default router.handler();`;
      expect(await check(source)).toHaveLength(1);
      expect(await check(source, 'pages/api/posts.ts', { authFunctions: ['protect2'] })).toEqual(
        [],
      );
    });

    it('says "every method" when .all() carries the auth', async () => {
      const [finding] = await check(
        `${HEAD}import { requireAuth } from 'next-auth';\nconst router = createRouter();\nrouter.all(requireAuth, (q, r) => r.json([]));\nrouter.post(${write});\nexport default router.handler();`,
      );
      expect(finding?.message).toContain('checks the session for every method');
    });
  });
});

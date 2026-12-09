import type { NextApiRequest, NextApiResponse } from 'next';
import { prisma } from '@/lib/db';
import { verifySession } from '@/lib/session';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const session = await verifySession(req.cookies.session);
  if (session?.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });
  const users = await prisma.user.findMany();
  res.status(200).json(users);
}

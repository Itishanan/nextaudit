import type { NextApiRequest, NextApiResponse } from 'next';
import { prisma } from '@/lib/db';
import { verifySession } from '@/lib/session';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const session = await verifySession(req.cookies.session);
  if (!session) return res.status(401).json({ error: 'Unauthorized' });
  if (req.method === 'GET') {
    return res.status(200).json(await prisma.note.findMany({ where: { userId: session.userId } }));
  }
  if (req.method === 'POST') {
    const note = await prisma.note.create({ data: { ...req.body, userId: session.userId } });
    return res.status(201).json(note);
  }
  return res.status(405).end();
}

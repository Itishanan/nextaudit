import type { NextApiRequest, NextApiResponse } from 'next';
import { prisma } from '@/lib/db';

// VULNERABLE: Pages Router API route that trusts middleware.ts.
export default async function handler(_req: NextApiRequest, res: NextApiResponse) {
  const users = await prisma.user.findMany();
  res.status(200).json(users);
}

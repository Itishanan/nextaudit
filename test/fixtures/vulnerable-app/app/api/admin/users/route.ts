import { NextResponse } from 'next/server';
import { prisma } from '@/lib/db';

// VULNERABLE: relies on middleware.ts for auth.
export async function GET() {
  const users = await prisma.user.findMany({ select: { id: true, email: true, role: true } });
  return NextResponse.json(users);
}

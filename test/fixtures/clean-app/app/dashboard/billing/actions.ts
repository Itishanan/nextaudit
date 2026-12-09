'use server';

import { cookies } from 'next/headers';
import { prisma } from '@/lib/db';
import { verifySession } from '@/lib/session';

async function requireCustomer() {
  const session = await verifySession((await cookies()).get('session')?.value);
  if (!session) throw new Error('Unauthorized');
  return session;
}

export async function getInvoices() {
  const session = await requireCustomer();
  return prisma.invoice.findMany({ where: { customerId: session.userId } });
}

export async function cancelSubscription(subscriptionId: string) {
  const session = await requireCustomer();
  await prisma.subscription.update({
    where: { id: subscriptionId, customerId: session.userId },
    data: { status: 'canceled' },
  });
}

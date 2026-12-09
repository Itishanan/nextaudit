'use server';

import { prisma } from '@/lib/db';

// VULNERABLE (NA003): reads every invoice; relies on middleware for auth.
export async function getInvoices(customerId: string) {
  return prisma.invoice.findMany({ where: { customerId } });
}

// VULNERABLE (NA001): mutates without an auth check.
export async function cancelSubscription(subscriptionId: string) {
  await prisma.subscription.update({ where: { id: subscriptionId }, data: { status: 'canceled' } });
}

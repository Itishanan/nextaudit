'use server';

import { revalidatePath } from 'next/cache';
import { prisma } from '@/lib/db';

// VULNERABLE: anyone can POST to this action and create posts as anybody.
export async function createPost(formData: FormData) {
  const title = String(formData.get('title'));
  await prisma.post.create({ data: { title, authorId: String(formData.get('authorId')) } });
  revalidatePath('/');
}

// VULNERABLE: arrow function action that deletes data.
export const deleteComment = async (id: string) => {
  await prisma.comment.delete({ where: { id } });
};

// VULNERABLE: forwards a mutation to an internal API.
export async function chargeCustomer(customerId: string, amount: number) {
  await fetch('https://billing.internal/charge', {
    method: 'POST',
    body: JSON.stringify({ customerId, amount }),
  });
}

// Read-only: not reported by NA001.
export async function listPosts() {
  return prisma.post.findMany();
}

// Public by design (configurable via `publicActions`).
export async function signUp(formData: FormData) {
  await prisma.user.create({ data: { email: String(formData.get('email')) } });
}

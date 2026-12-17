'use server';

import { revalidatePath } from 'next/cache';
import { auth } from '@/auth';
import { prisma } from '@/lib/db';
import { getViewerOrThrow } from '@/lib/auth';
import { ratelimit } from '@/lib/ratelimit';
import { headers } from 'next/headers';

export async function createPost(formData: FormData) {
  const session = await auth();
  if (!session?.user) throw new Error('Unauthorized');
  await prisma.post.create({
    data: { title: String(formData.get('title')), authorId: session.user.id },
  });
  revalidatePath('/');
}

export const deleteComment = async (id: string) => {
  const viewer = await getViewerOrThrow();
  await prisma.comment.delete({ where: { id, authorId: viewer.id } });
};

export async function listPosts() {
  return prisma.post.findMany();
}

export async function signUp(formData: FormData) {
  const ip = (await headers()).get('x-forwarded-for') ?? 'unknown';
  const { success } = await ratelimit.limit(ip);
  if (!success) throw new Error('Too many attempts');
  await prisma.user.create({ data: { email: String(formData.get('email')) } });
}

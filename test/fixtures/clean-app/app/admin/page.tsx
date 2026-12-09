import { redirect } from 'next/navigation';
import { auth } from '@/auth';
import { prisma } from '@/lib/db';

export default async function AdminPage() {
  const session = await auth();
  if (session?.user.role !== 'admin') redirect('/login');
  const users = await prisma.user.findMany();

  async function banUser(formData: FormData) {
    'use server';
    const current = await auth();
    if (current?.user.role !== 'admin') throw new Error('Forbidden');
    await prisma.user.update({
      where: { id: String(formData.get('id')) },
      data: { banned: true },
    });
  }

  return (
    <form action={banUser}>
      {users.map((u) => (
        <button key={u.id} name="id" value={u.id}>
          Ban {u.name}
        </button>
      ))}
    </form>
  );
}

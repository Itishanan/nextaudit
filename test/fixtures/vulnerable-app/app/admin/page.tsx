import { prisma } from '@/lib/db';

export default async function AdminPage() {
  const users = await prisma.user.findMany();

  // VULNERABLE: inline server action without an auth check.
  async function banUser(formData: FormData) {
    'use server';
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

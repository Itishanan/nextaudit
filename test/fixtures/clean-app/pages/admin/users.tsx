import type { GetServerSideProps } from 'next';
import { prisma } from '@/lib/db';
import { verifySession } from '@/lib/session';

export const getServerSideProps: GetServerSideProps = async ({ req }) => {
  const session = await verifySession(req.cookies.session);
  if (session?.role !== 'admin') return { notFound: true };
  const users = await prisma.user.findMany({ select: { id: true, email: true } });
  return { props: { users } };
};

export default function AdminUsers({ users }: { users: { id: string; email: string }[] }) {
  return <ul>{users.map((u) => <li key={u.id}>{u.email}</li>)}</ul>;
}

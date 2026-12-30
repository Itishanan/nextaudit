import type { GetServerSideProps } from 'next';
import { prisma } from '@/lib/db';

// VULNERABLE: getServerSideProps loads every user for an admin page without checking the session.
export const getServerSideProps: GetServerSideProps = async () => {
  const users = await prisma.user.findMany({ select: { id: true, email: true } });
  return { props: { users } };
};

export default function AdminUsers({ users }: { users: { id: string; email: string }[] }) {
  return <ul>{users.map((u) => <li key={u.id}>{u.email}</li>)}</ul>;
}

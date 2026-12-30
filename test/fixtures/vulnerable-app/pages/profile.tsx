import type { GetServerSideProps } from 'next';
import { prisma } from '@/lib/db';
import { verifySession } from '@/lib/session';

// VULNERABLE: the password hash is serialized into the page HTML.
export const getServerSideProps: GetServerSideProps = async ({ req }) => {
  const session = await verifySession(req.cookies.session);
  const user = await prisma.user.findUnique({ where: { id: session?.userId } });
  return { props: { name: user?.name, passwordHash: user?.passwordHash } };
};

export default function Profile({ name }: { name: string }) {
  return <h1>{name}</h1>;
}

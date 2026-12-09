import { auth } from '@/auth';

/** Project-specific helper: nextaudit follows imports to see that it checks the session. */
export async function getViewerOrThrow() {
  const session = await auth();
  if (!session?.user) throw new Error('Unauthorized');
  return session.user;
}

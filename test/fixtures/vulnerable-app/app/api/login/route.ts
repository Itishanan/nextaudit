import { verifyPassword } from '@/lib/passwords';

// VULNERABLE: unlimited password guesses.
export async function POST(request: Request) {
  const { email, password } = await request.json();
  const ok = await verifyPassword(email, password);
  return Response.json({ ok }, { status: ok ? 200 : 401 });
}

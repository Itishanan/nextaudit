import { cookies } from 'next/headers';

// VULNERABLE: the session cookie is readable by JavaScript and sent over HTTP.
export async function POST(request: Request) {
  const { token } = await request.json();
  (await cookies()).set('session', token, { path: '/' });
  return Response.json({ ok: true });
}

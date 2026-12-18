import { cookies } from 'next/headers';

export async function POST(request: Request) {
  const { token } = await request.json();
  (await cookies()).set('session', token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    path: '/',
  });
  return Response.json({ ok: true });
}

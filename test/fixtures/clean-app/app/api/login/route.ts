import { Ratelimit } from '@upstash/ratelimit';
import { Redis } from '@upstash/redis';
import { verifyPassword } from '@/lib/passwords';

const ratelimit = new Ratelimit({ redis: Redis.fromEnv(), limiter: Ratelimit.slidingWindow(5, '1 m') });

export async function POST(request: Request) {
  const ip = request.headers.get('x-forwarded-for') ?? 'unknown';
  const { success } = await ratelimit.limit(ip);
  if (!success) return Response.json({ error: 'Too many attempts' }, { status: 429 });
  const { email, password } = await request.json();
  const ok = await verifyPassword(email, password);
  return Response.json({ ok }, { status: ok ? 200 : 401 });
}

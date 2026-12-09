import { NextResponse } from 'next/server';

// Not covered by the middleware matcher: intentionally public.
export async function GET() {
  return NextResponse.json({ status: 'ok' });
}

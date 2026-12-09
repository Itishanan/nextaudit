import { NextResponse, type NextRequest } from 'next/server';
import { verifySession } from '@/lib/session';

// Optimistic redirect only: every handler and action re-checks the session.
export async function middleware(request: NextRequest) {
  const session = await verifySession(request.cookies.get('session')?.value);
  if (!session) {
    return NextResponse.redirect(new URL('/login', request.url));
  }
  return NextResponse.next();
}

export const config = {
  matcher: ['/dashboard/:path*', '/api/admin/:path*'],
};

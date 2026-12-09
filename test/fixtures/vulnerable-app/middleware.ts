import { NextResponse, type NextRequest } from 'next/server';
import { verifySession } from '@/lib/session';

// The only place this app checks authentication.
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

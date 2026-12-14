const ALLOWED_HOSTS = ['api.example.com', 'cdn.example.com'];

export async function GET(request: Request) {
  const target = new URL(new URL(request.url).searchParams.get('url') ?? '', 'https://api.example.com');
  if (!ALLOWED_HOSTS.includes(target.hostname) || target.protocol !== 'https:') {
    return new Response('Forbidden', { status: 403 });
  }
  const res = await fetch(target);
  return new Response(await res.text());
}

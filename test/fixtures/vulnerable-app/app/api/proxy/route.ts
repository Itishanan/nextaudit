export async function GET(request: Request) {
  const target = new URL(request.url).searchParams.get('url');
  const res = await fetch(target as string);
  return new Response(await res.text());
}

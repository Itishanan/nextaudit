import 'server-only';

export async function track(event: string) {
  await fetch('https://analytics.example.com/v1/track', {
    method: 'POST',
    headers: { Authorization: `Bearer ${process.env.ANALYTICS_ADMIN_TOKEN}` },
    body: JSON.stringify({ event, site: process.env.NEXT_PUBLIC_SITE_URL }),
  });
}

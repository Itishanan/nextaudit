export async function track(event: string) {
  // VULNERABLE: an admin token referenced from client-reachable code.
  await fetch('https://analytics.example.com/v1/track', {
    method: 'POST',
    headers: { Authorization: `Bearer ${process.env.NEXT_PUBLIC_ANALYTICS_ADMIN_TOKEN}` },
    body: JSON.stringify({ event, site: process.env.NEXT_PUBLIC_SITE_URL }),
  });
}

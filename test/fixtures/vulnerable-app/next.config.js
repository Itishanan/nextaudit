/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  // VULNERABLE: the image optimizer will fetch from any host.
  images: { remotePatterns: [{ protocol: 'https', hostname: '**' }] },
  // VULNERABLE: only one of the recommended security headers is set.
  async headers() {
    return [
      {
        source: '/(.*)',
        headers: [{ key: 'X-Frame-Options', value: 'DENY' }],
      },
    ];
  },
  // VULNERABLE: original client source is published as .js.map files.
  productionBrowserSourceMaps: true,
};

module.exports = nextConfig;

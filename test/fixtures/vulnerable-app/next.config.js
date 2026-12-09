/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  // VULNERABLE: only one of the recommended security headers is set.
  async headers() {
    return [
      {
        source: '/(.*)',
        headers: [{ key: 'X-Frame-Options', value: 'DENY' }],
      },
    ];
  },
};

module.exports = nextConfig;

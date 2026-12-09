/** @type {import('next').NextConfig} */
const nextConfig = {
  transpilePackages: ['vigilante_lib'],
  reactStrictMode: true,
  // Next 15+ name for experimental.serverComponentsExternalPackages.
  serverExternalPackages: ['execa', 'meow'],
  // Security headers (R59). CSP allows the inline scripts/styles Next.js
  // emits for hydration ('unsafe-inline') but blocks everything else from
  // foreign origins; no 'unsafe-eval' — the production build does not need
  // it. If a future dependency needs eval, add it here deliberately.
  async headers() {
    return [
      {
        source: '/:path*',
        headers: [
          {
            key: 'Content-Security-Policy',
            value:
              "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'"
          },
          { key: 'X-Frame-Options', value: 'DENY' },
          {
            key: 'Strict-Transport-Security',
            value: 'max-age=63072000; includeSubDomains'
          },
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' }
        ]
      }
    ];
  }
  // The Next 14 `eslint` config key was removed in Next 16; linting is
  // configured by eslint.config.mjs and run via the lint script.
};

export default nextConfig;

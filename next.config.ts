import type { NextConfig } from "next";

/**
 * Sent with every response. The Content-Security-Policy for pages carries a nonce and is set per
 * request in proxy.ts; the one here covers what is not a page (the API, static files).
 */
const SECURITY_HEADERS = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "same-origin" },
  { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
  { key: "Cross-Origin-Resource-Policy", value: "same-origin" },
  { key: "Cross-Origin-Embedder-Policy", value: "require-corp" },
  { key: "X-Permitted-Cross-Domain-Policies", value: "none" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=(), payment=(), usb=()" },
];

// Nothing loads, frames or posts from a response that is not a page.
const NOT_A_PAGE = [{ key: "Content-Security-Policy", value: "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" }];

const nextConfig: NextConfig = {
  // These talk to Postgres and the Docker engine with native or ESM-only code; keep them out of the bundle.
  serverExternalPackages: ["pg", "pg-boss", "dockerode"],
  // Do not name the framework in a response header. Found by Qaphela's first scan of itself.
  poweredByHeader: false,
  // A browser's recorded traffic (a HAR file) is imported through a server action, and is larger than the 1 MB default.
  experimental: { serverActions: { bodySizeLimit: "32mb" }, proxyClientMaxBodySize: "32mb" },
  async headers() {
    return [
      { source: "/:path*", headers: SECURITY_HEADERS },
      { source: "/api/:path*", headers: NOT_A_PAGE },
      { source: "/_next/static/:path*", headers: NOT_A_PAGE },
    ];
  },
};

export default nextConfig;

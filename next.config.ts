import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // These talk to Postgres and the Docker engine with native or ESM-only code; keep them out of the bundle.
  serverExternalPackages: ["pg", "pg-boss", "dockerode"],
};

export default nextConfig;

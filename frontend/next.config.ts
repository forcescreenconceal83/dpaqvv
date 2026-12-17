import path from "node:path";
import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // Self-contained server in .next/standalone, used by frontend/Dockerfile
  output: "standalone",
  // Local development only: forwards /api/* to the backend. In production Caddy routes /api/*
  // straight to the backend (see deploy/Caddyfile). Rewrites are fixed when `next build` runs,
  // so QP_BACKEND_URL must be set at build time, not when the server starts.
  async rewrites() {
    const backend = (process.env.QP_BACKEND_URL || "http://127.0.0.1:8000").replace(/\/+$/, "");
    return [{ source: "/api/:path*", destination: `${backend}/api/:path*` }];
  },
  cacheComponents: true,
  partialPrefetching: true,
  turbopack: {
    // Pin the root so a stray lockfile in the user's home dir isn't picked up.
    root: path.resolve(__dirname),
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
};

export default nextConfig;

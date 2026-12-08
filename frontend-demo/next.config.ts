import type { NextConfig } from "next";

// The browser only talks to this Next.js server; /api/* is proxied to the hub (the FastAPI backend), so there
// are no CORS problems and no backend URL inside components.
//
// API_ORIGIN is read when the app is BUILT or `next dev` starts, because rewrites are fixed then:
//   local:   API_ORIGIN=http://127.0.0.1:8080 in frontend/.env.local (Splunk uses 8000 on the dev laptop)
//   Docker:  a build argument (http://app:8000 in docker-compose.yml)
const API_ORIGIN = process.env.API_ORIGIN ?? "http://127.0.0.1:8000";

const nextConfig: NextConfig = {
  output: "standalone",   // a self-contained server for the Docker image
  reactStrictMode: true,
  compress: false,        // Hunter mode reads the hunt line by line; gzip would hold the lines back
  devIndicators: false,   // no floating dev badge (it covered content in screenshots)
  experimental: {
    // Real models can take minutes on a long report, and IOCHunter may hunt for up to IOC_HUNTER_MAX_SECONDS
    // (30 min by default, set in the IOC service); the proxy's default timeout is 30 s. 40 min, so the hub answers first.
    proxyTimeout: 2_400_000,
  },
  async rewrites() {
    // /hub-health: the hub's own GET /health (it is not under /api), for the live status line.
    return [
      { source: "/api/:path*", destination: `${API_ORIGIN}/api/:path*` },
      { source: "/hub-health", destination: `${API_ORIGIN}/health` },
    ];
  },
};

export default nextConfig;

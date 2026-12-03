import type { NextConfig } from "next";

// Static export: FastAPI (apps/api) serves the built `out/` directory and the API on one origin.
const nextConfig: NextConfig = {
  output: "export",
  images: { unoptimized: true },
  poweredByHeader: false,
};

export default nextConfig;

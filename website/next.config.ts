import { createMDX } from "fumadocs-mdx/next";
import type { NextConfig } from "next";

const withMDX = createMDX();

const nextConfig: NextConfig = {
  // Static export: `next build` writes plain HTML/CSS/JS to out/, ready for any static host.
  output: "export",
  // GitHub Pages serves a project site from /<repo>; the deploy workflow passes that prefix in.
  // Empty (no prefix) locally and on a custom domain.
  basePath: process.env.PAGES_BASE_PATH || undefined,
  // every page as <path>/index.html, so /docs works on any static host
  trailingSlash: true,
  // the code is open source anyway; maps make production errors readable
  productionBrowserSourceMaps: true,
  images: {
    unoptimized: true,
  },
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
};

export default withMDX(nextConfig);

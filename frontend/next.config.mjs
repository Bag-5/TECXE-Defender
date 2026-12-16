/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  // Pin the Turbopack workspace root to this package so a lockfile in a parent
  // directory is not picked up during builds.
  turbopack: {
    root: import.meta.dirname,
  },
};

export default nextConfig;

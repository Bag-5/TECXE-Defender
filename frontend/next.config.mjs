/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  // Pin the Turbopack workspace root to this package so a lockfile in a parent
  // directory is not picked up during builds.
  turbopack: {
    root: import.meta.dirname,
  },
  // Next.js 16 dev server blocks /_next/* resources when the page is opened via
  // an origin other than localhost (e.g. http://127.0.0.1:3000), which stops
  // client JS from loading and leaves the dashboard stuck on its boot screen.
  allowedDevOrigins: ["127.0.0.1", "localhost"],
};

export default nextConfig;

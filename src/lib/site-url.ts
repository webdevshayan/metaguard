/**
 * Public origin for canonical/OG URLs. On Vercel the platform-injected URLs
 * win (production emits VERCEL_PROJECT_PRODUCTION_URL, previews emit their
 * own host); the explicit env vars are for self-hosting/custom domains. The
 * final fallback is the project's known domain. Never localhost.
 */
export const SITE_URL =
  process.env.NEXT_PUBLIC_APP_URL ??
  process.env.NEXTAUTH_URL ??
  (process.env.VERCEL_PROJECT_PRODUCTION_URL
    ? `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}`
    : undefined) ??
  (process.env.VERCEL_URL ? `https://${process.env.VERCEL_URL}` : undefined) ??
  "https://metaguard.vercel.app";

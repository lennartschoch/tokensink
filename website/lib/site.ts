// Server-side only: the public address the site is deployed at, for canonical URLs, the sitemap
// and social cards. The deploy workflow sets SITE_URL (with the GitHub Pages path, if any).
export const siteUrl = (process.env.SITE_URL || "http://localhost:3000").replace(/\/$/, "");

export const siteName = "tokensink";
export const tagline = "Flush hackers down the drain";
export const description =
  "tokensink is a free, open-source deception server for AI pentest agents. It hands them a maze of realistic fake services, so they burn their tokens chasing secrets that don't exist.";

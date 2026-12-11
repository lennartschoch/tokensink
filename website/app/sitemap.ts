import type { MetadataRoute } from "next";
import { siteUrl } from "@/lib/site";
import { source } from "@/lib/source";

export const dynamic = "force-static";

/** Absolute URL of a page, with the trailing slash the export uses. */
const pageUrl = (path: string) => `${siteUrl}${path.replace(/\/?$/, "/")}`;

/** The landing page and every docs page. */
export default function sitemap(): MetadataRoute.Sitemap {
  return [
    { url: pageUrl("/"), priority: 1 },
    ...source.getPages().map((page) => ({ url: pageUrl(page.url), priority: 0.7 })),
  ];
}

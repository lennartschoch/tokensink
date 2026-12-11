import Link from "next/link";
import type { ComponentProps } from "react";

export type SiteLinkProps = ComponentProps<"a"> & { href: string; newTab?: boolean };

/**
 * A link that works under any base path: site pages ("/docs") go through next/link, which adds
 * the GitHub Pages prefix; anchors ("#threat") and other sites stay plain links.
 */
export function SiteLink({ href, newTab = false, children, ...props }: SiteLinkProps) {
  const tab = newTab ? { target: "_blank", rel: "noopener noreferrer" } : {};
  if (href.startsWith("/")) {
    return (
      <Link href={href} prefetch={newTab ? false : undefined} {...tab} {...props}>
        {children}
      </Link>
    );
  }
  return (
    <a href={href} {...tab} {...props}>
      {children}
    </a>
  );
}

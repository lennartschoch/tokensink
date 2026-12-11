import { DocsLayout } from "fumadocs-ui/layouts/docs";
import "./docs.css";
import { RootProvider } from "fumadocs-ui/provider/next";
import type { ReactNode } from "react";
import { Mark } from "@/components/icons";
import { links } from "@/lib/content";
import { source } from "@/lib/source";

const searchApi = `${process.env.PAGES_BASE_PATH || ""}/api/search`;

export default function Layout({ children }: { children: ReactNode }) {
  return (
    <RootProvider
      search={{
        options: {
          type: "static",
          api: searchApi,
        },
      }}
    >
      <DocsLayout
        tree={source.getPageTree()}
        githubUrl={links.github}
        nav={{
          title: (
            <span className="flex items-center gap-[9px]">
              <Mark className="size-[22px] dark:hidden" />
              <Mark inverted className="hidden size-[22px] dark:block" />
              <span className="font-display text-[15px] leading-none font-medium tracking-[-.04em]">
                tokensink
              </span>
            </span>
          ),
          url: "/",
        }}
        sidebar={{
          defaultOpenLevel: 2,
        }}
      >
        {children}
      </DocsLayout>
    </RootProvider>
  );
}

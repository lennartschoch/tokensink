import { links } from "@/lib/content";
import { Brand } from "./Brand";
import { SiteLink } from "./SiteLink";

export function Footer() {
  return (
    <footer className="border-t border-line bg-ink text-mist">
      <div className="wrap flex flex-wrap items-center gap-x-8 gap-y-4 pt-7 pb-9">
        <Brand small inverted />
        <nav aria-label="Footer" className="mono ml-auto flex flex-wrap gap-x-[22px] gap-y-2">
          <SiteLink href={links.github} className="no-underline hover:text-paper">
            GitHub
          </SiteLink>
          <SiteLink href={links.docs} className="no-underline hover:text-paper">
            Docs
          </SiteLink>
        </nav>
      </div>
    </footer>
  );
}

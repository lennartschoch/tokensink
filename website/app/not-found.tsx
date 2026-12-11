import type { Metadata } from "next";
import { Brand } from "@/components/Brand";
import { Button } from "@/components/Button";
import { links } from "@/lib/content";
import { siteName } from "@/lib/site";

export const metadata: Metadata = {
  title: `404 — ${siteName}`,
  description: "Page not found.",
};

export default function NotFound() {
  return (
    <main className="flex min-h-svh flex-col bg-paper text-ink">
      <header className="wrap py-[22px]">
        <Brand />
      </header>
      <section className="wrap flex flex-1 flex-col items-center justify-center gap-6 py-16 text-center">
        <p className="mono text-signal">404</p>
        <h1 className="text-[clamp(2rem,5vw,3.5rem)] leading-none font-medium tracking-[-.045em]">
          Nothing down this pipe.
        </h1>
        <p className="max-w-[30em] text-base text-graphite">
          The page you requested does not exist. Head back to the home page or browse the
          documentation.
        </p>
        <div className="flex flex-wrap items-center justify-center gap-3.5">
          <Button href="/" variant="primary">
            Back home
          </Button>
          <Button href={links.docs}>Read the docs</Button>
        </div>
      </section>
    </main>
  );
}

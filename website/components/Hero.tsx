"use client";

import { useRef } from "react";
import { links } from "@/lib/content";
import { progress } from "@/lib/math";
import { useScene } from "@/lib/useScene";
import { Brand } from "./Brand";
import { Button } from "./Button";
import { GitHubIcon } from "./icons";
import { SiteLink } from "./SiteLink";

/** The white hero. Its stage stays pinned while the tall track scrolls the flush animation. */
export function Hero() {
  const track = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLDivElement>(null);
  const copy = useRef<HTMLDivElement>(null);
  const black = useRef<HTMLDivElement>(null);
  const { supported: webgl } = useScene(async () => {
    const { mountToilet } = await import("@/scenes/toilet");
    return mountToilet(canvas.current!, {
      track: track.current!,
      onFrame(p) {
        const out = progress(p, 0, 0.1);
        copy.current!.style.opacity = String(1 - out);
        copy.current!.style.transform = `translateY(${-50 * out}px)`;
        black.current!.style.opacity = String(progress(p, 0.84, 0.97));
      },
    });
  });

  return (
    <div id="hero" ref={track} className={webgl ? "relative h-[480vh]" : "relative"}>
      <section className="sticky top-0 flex h-svh flex-col overflow-hidden bg-paper">
        <div ref={canvas} aria-hidden="true" className="absolute inset-0" />

        <header className="relative z-2">
          <div className="wrap flex items-center gap-7 py-[22px]">
            <Brand />
            <nav aria-label="Primary" className="ml-auto hidden gap-7 text-sm md:flex">
              <SiteLink href={links.docs} className="text-graphite no-underline hover:text-ink">
                Docs
              </SiteLink>
              <SiteLink href={links.github} className="text-graphite no-underline hover:text-ink">
                GitHub
              </SiteLink>
            </nav>
            <Button href="#threat" variant="primary" size="sm" className="max-md:ml-auto">
              How it works
            </Button>
          </div>
        </header>

        <div className="relative z-2 flex flex-1 items-center">
          <div className="wrap">
            <div
              ref={copy}
              className="halo-light mx-auto flex max-w-[48rem] flex-col items-center gap-[22px] py-8 text-center will-change-[opacity,transform] min-[900px]:gap-7"
            >
              <h1 className="text-[clamp(2.7rem,7.4vw,6.4rem)] leading-[.96] font-medium tracking-[-.05em] text-balance">
                Flush hackers down the drain
              </h1>
              <p className="max-w-[31em] text-base text-balance text-graphite min-[900px]:text-lg">
                tokensink is a free, open-source deception server for AI pentest agents. It hands
                them a maze of realistic fake services, so they burn their tokens chasing secrets
                that don&apos;t exist.
              </p>
              <div className="flex flex-wrap items-center justify-center gap-3.5">
                <Button href="#threat" variant="primary">
                  How it works
                </Button>
                <Button href={links.docs}>Read the docs</Button>
                <Button
                  href={links.github}
                  size="icon"
                  aria-label="tokensink on GitHub"
                  title="GitHub"
                >
                  <GitHubIcon />
                </Button>
              </div>
            </div>
          </div>
        </div>

        {/* the dive ends in black, which the dark section picks up */}
        <div ref={black} className="pointer-events-none absolute inset-0 z-3 bg-ink opacity-0" />
      </section>
    </div>
  );
}

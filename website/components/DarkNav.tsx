"use client";

import { useEffect, useState } from "react";
import { links } from "@/lib/content";
import { Brand } from "./Brand";
import { Button } from "./Button";
import { GitHubIcon } from "./icons";

/**
 * Persistent top navigation bar that fades in once the visitor enters the dark section of the
 * landing page, keeping Docs and GitHub one click away throughout the film and FAQ.
 */
export function DarkNav() {
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    const hero = document.getElementById("hero");
    if (!hero) return;
    const listeners = new AbortController();
    let raf = 0;

    const update = () => {
      raf = 0;
      setVisible(hero.getBoundingClientRect().bottom <= window.innerHeight * 1.02);
    };
    const schedule = () => {
      if (!raf) raf = requestAnimationFrame(update);
    };

    const passive = { passive: true, signal: listeners.signal };
    window.addEventListener("scroll", schedule, passive);
    window.addEventListener("resize", schedule, passive);
    update();

    return () => {
      listeners.abort();
      cancelAnimationFrame(raf);
    };
  }, []);

  return (
    <header
      aria-label="Site"
      aria-hidden={!visible}
      inert={!visible || undefined}
      className={`fixed inset-x-0 top-0 z-20 border-b border-line/80 bg-ink/80 backdrop-blur-md transition-[opacity,translate] duration-300 motion-reduce:transition-none ${
        visible ? "translate-y-0 opacity-100" : "pointer-events-none -translate-y-2 opacity-0"
      }`}
    >
      <div className="wrap flex items-center justify-between py-3 md:py-3.5">
        <Brand small inverted />
        <nav aria-label="Dark section" className="flex items-center gap-2.5">
          <Button href={links.docs} variant="line" size="sm" className="h-[34px]">
            Docs
          </Button>
          <Button
            href={links.github}
            variant="line"
            size="icon"
            aria-label="tokensink on GitHub"
            title="GitHub"
            className="size-[34px]"
          >
            <GitHubIcon />
          </Button>
        </nav>
      </div>
    </header>
  );
}

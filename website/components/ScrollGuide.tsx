"use client";

import { useEffect, useState } from "react";
import { animateScroll, maxScroll, prefersReducedMotion, stopY } from "@/lib/scroll";

const FLUSH_MS = 5000; // a glide through the whole hero takes this long, so the flush stays watchable

/**
 * Guides visitors through the page:
 * - in-page links glide to their section instead of jumping, playing the flush on the way;
 * - a "scroll" hint appears whenever the visitor hasn't scrolled by hand yet: idle at the top,
 *   or after a link glided them somewhere. Clicking it glides on to the next section.
 */
export function ScrollGuide() {
  const [on, setOn] = useState(false);
  const [dark, setDark] = useState(false);

  useEffect(() => {
    const hero = document.getElementById("hero")!;
    const stops = () => [...document.querySelectorAll<HTMLElement>("[data-stop]")];
    const listeners = new AbortController();
    const { signal } = listeners;
    let timer = 0;
    let raf = 0;
    let cancelGlide: (() => void) | null = null;

    const atEnd = () => {
      const last = stops().at(-1);
      return window.scrollY >= maxScroll() - 4 || (last && window.scrollY >= stopY(last) - 4);
    };
    const showHintSoon = (ms: number) => {
      clearTimeout(timer);
      timer = window.setTimeout(() => setOn(!cancelGlide && !atEnd()), ms);
    };
    const hideHint = () => {
      clearTimeout(timer);
      setOn(false);
    };
    const stopGlide = () => {
      cancelGlide?.();
      cancelGlide = null;
    };

    // scrolling by hand is the signal they've got it
    const manual = () => {
      stopGlide();
      hideHint();
      if (window.scrollY < 20) showHintSoon(3000);
    };
    const passive = { passive: true, signal };
    window.addEventListener("wheel", manual, passive);
    window.addEventListener("touchmove", manual, passive);
    window.addEventListener("touchstart", stopGlide, passive);
    window.addEventListener("mousedown", stopGlide, passive);
    window.addEventListener(
      "keydown",
      (e) => {
        stopGlide();
        if (["ArrowDown", "ArrowUp", "PageDown", "PageUp", " ", "Home", "End"].includes(e.key))
          manual();
      },
      { signal },
    );
    window.addEventListener(
      "mousemove",
      () => {
        if (window.scrollY < 20) showHintSoon(3000);
      },
      passive,
    );
    showHintSoon(3000);

    // light on the white hero, dark once the page has gone black
    const updateTint = () => {
      raf = 0;
      setDark(hero.getBoundingClientRect().bottom < window.innerHeight * 1.1);
    };
    const scheduleTint = () => {
      if (!raf) raf = requestAnimationFrame(updateTint);
    };
    window.addEventListener("scroll", scheduleTint, passive);
    window.addEventListener("resize", scheduleTint, passive);
    updateTint();

    document.addEventListener(
      "click",
      (e) => {
        const a = (e.target as Element).closest<HTMLAnchorElement>('a[href^="#"]');
        const id = a?.getAttribute("href")!.slice(1);
        const dest = id && document.getElementById(id);
        if (!a || !dest || prefersReducedMotion()) return;
        e.preventDefault();
        stopGlide();
        hideHint();

        const from = window.scrollY;
        const target = dest.matches("[data-stop]")
          ? dest
          : dest.querySelector<HTMLElement>("[data-stop]");
        let to = target ? stopY(target) : dest.getBoundingClientRect().top + from;
        if (a.dataset.next !== undefined) {
          // the hint moves on to whichever section comes next
          const next = stops()
            .map(stopY)
            .find((y) => y > from + 20);
          if (next !== undefined) to = next;
        }
        to = Math.max(0, Math.min(maxScroll(), to));

        // the part of the trip inside the hero plays at the flush pace; the rest is a quick glide
        const heroTop = hero.offsetTop;
        const heroEnd = heroTop + hero.offsetHeight - window.innerHeight;
        const inHero = Math.max(0, Math.min(Math.max(from, to), heroEnd) - Math.min(from, to));
        const rest = Math.abs(to - from) - inHero;
        const ms = Math.min(
          6500,
          (FLUSH_MS * inHero) / Math.max(1, heroEnd - heroTop) +
            Math.min(1800, Math.max(700, (rest / window.innerHeight) * 600)),
        );
        cancelGlide = animateScroll(to, ms, () => {
          cancelGlide = null;
          history.replaceState(null, "", `#${id}`);
          showHintSoon(1500);
        });
      },
      { signal },
    );

    return () => {
      listeners.abort();
      stopGlide();
      clearTimeout(timer);
      cancelAnimationFrame(raf);
    };
  }, []);

  return (
    <a
      href="#threat"
      data-next
      aria-label="Scroll to see how it works"
      aria-hidden={!on}
      tabIndex={on ? undefined : -1}
      className={`mono fixed bottom-7 left-1/2 z-20 flex -translate-x-1/2 flex-col items-center gap-2.5 px-3.5 py-2 no-underline transition-[opacity,translate] duration-600 ${
        on ? "translate-y-0 opacity-100" : "pointer-events-none translate-y-2 opacity-0"
      } ${dark ? "text-mist hover:text-paper" : "text-graphite hover:text-ink"}`}
    >
      <span
        aria-hidden="true"
        className="relative h-[34px] w-[22px] rounded-xl border-[1.5px] border-current"
      >
        <i className="absolute top-[7px] left-1/2 -ml-[1.5px] h-[7px] w-[3px] animate-wheel rounded-xs bg-current motion-reduce:animate-none" />
      </span>
      Scroll
    </a>
  );
}

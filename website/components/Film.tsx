"use client";

import { useEffect, useRef, type ReactNode } from "react";
import { links, traps } from "@/lib/content";
import { clamp01 } from "@/lib/math";
import { isDesktop } from "@/lib/scroll";
import { useScene } from "@/lib/useScene";
import { Button } from "./Button";
import { GitHubIcon } from "./icons";
import { Accordion } from "./Accordion";

/**
 * A chapter of the film. On desktop its text is pinned to the middle of the screen while the block
 * scrolls past, so the animation plays on beside it.
 */
function Chapter(props: {
  title: string;
  body: ReactNode;
  children?: ReactNode;
  className?: string;
}) {
  return (
    <div
      data-stop="pin"
      className={`max-lg:flex max-lg:flex-col max-lg:justify-center max-lg:py-[38vh] lg:min-h-[180vh] lg:pt-[40vh] ${props.className ?? ""}`}
    >
      <div className="lg:sticky lg:top-[50vh] lg:-translate-y-1/2">
        <div className="mb-9 flex max-w-[48rem] flex-col gap-[18px]">
          <h2 className="text-[clamp(2rem,4.6vw,3.7rem)] leading-none font-medium tracking-[-.045em] text-balance">
            {props.title}
          </h2>
          <p className="max-w-[36em] text-[17px] text-mist">{props.body}</p>
        </div>
        {props.children}
      </div>
    </div>
  );
}

/** The dark section: four pinned chapters over the globe film, ending in the cloud. */
export function Film() {
  const section = useRef<HTMLElement>(null);
  const host = useRef<HTMLDivElement>(null);
  const texts = useRef<HTMLDivElement>(null);
  const column = useRef<HTMLDivElement>(null);
  const cloud = useRef<HTMLDivElement>(null);
  const cloudCopy = useRef<HTMLDivElement>(null);
  // the globe's code loads once the section is about a screen away
  const { scene: globe, supported: webgl } = useScene(async () => {
    const { mountGlobe } = await import("@/scenes/globe");
    return mountGlobe({
      host: host.current!,
      labels: [...host.current!.querySelectorAll<HTMLElement>("[data-trap-label]")],
      chapters: [...section.current!.querySelectorAll<HTMLElement>('[data-stop="pin"]')],
      cloud: cloud.current!,
      cloudCopy: cloudCopy.current!,
      column: column.current!,
      texts: texts.current!,
    });
  }, section);

  // desktop: each chapter's text fades in as it reaches the middle of the screen and out as it leaves
  useEffect(() => {
    const pinned = [...section.current!.querySelectorAll<HTMLElement>('[data-stop="pin"] > div')];
    const listeners = new AbortController();
    let raf = 0;
    const fade = () => {
      raf = 0;
      const desk = isDesktop();
      const vh = window.innerHeight;
      for (const t of pinned) {
        if (!desk) {
          t.style.opacity = "";
          continue;
        }
        const r = t.getBoundingClientRect();
        const d = Math.abs(r.top + r.height / 2 - vh / 2);
        t.style.opacity = clamp01(1 - (d - 8) / (vh * 0.32)).toFixed(3);
      }
    };
    const schedule = () => {
      if (!raf) raf = requestAnimationFrame(fade);
    };
    const passive = { passive: true, signal: listeners.signal };
    window.addEventListener("scroll", schedule, passive);
    window.addEventListener("resize", schedule, passive);
    fade();
    return () => {
      listeners.abort();
      cancelAnimationFrame(raf);
    };
  }, []);

  return (
    <section id="threat" ref={section} className="bg-ink pt-10 pb-24 text-paper">
      <div className="wrap grid grid-cols-1 items-start gap-x-16 lg:grid-cols-[minmax(0,5fr)_minmax(0,6fr)]">
        <div ref={texts} className="lg:relative lg:z-1 lg:col-start-1 lg:row-start-1">
          <Chapter
            title="Your infrastructure is being tested right now."
            body="Every service you put online is probed around the clock. Most of it used to be noise. Now AI pentest agents reason through your stack on their own, and they're smart enough to find real holes."
          />
          <Chapter
            className="max-lg:mt-[24vh] max-lg:pb-[30vh]"
            title="Give them something better to find."
            body="The best way to stay safe is still a secure system: patched dependencies, least privilege, secrets kept out of your repos, regular reviews. That work is never finished. While you do it, decoys pull attackers away from the real thing."
          />
          <Chapter
            title="Five real-world holes, ready to be found."
            body={
              <>
                tokensink mimics five kinds of vulnerability that turn up in real systems all the
                time. Each one looks and answers like the real thing, and each one leads to the
                next. Attackers find their way in through bait such as leaked{" "}
                <code className="font-mono">.env</code> files, Git configs and a fake Next.js RCE.
              </>
            }
          >
            <Accordion
              numbered
              items={traps.map((t) => ({ title: t.name, meta: t.kind, body: t.summary }))}
              onChange={(i) => globe.current?.setActiveTrap(i)}
            />
          </Chapter>
          <Chapter
            title="A little success at every step."
            body="AI agents stay on a target for as long as it seems to be working. tokensink is built to keep rewarding them: every probe returns something that looks like progress, so the agent stays convinced the real prize is just one step further."
          />
        </div>

        {/* desktop: the film fills the screen behind the text; phones: a strip pinned below DarkNav */}
        <figure
          hidden={!webgl}
          className="sticky top-[58px] z-1 m-0 border-b border-line bg-ink py-2 max-lg:order-first lg:top-0 lg:col-span-full lg:row-span-2 lg:row-start-1 lg:mx-[calc(50%-50vw)] lg:h-screen lg:border-0 lg:bg-transparent lg:py-0 lg:z-0"
        >
          <div ref={host} aria-hidden="true" className="relative h-[34vh] w-full lg:h-full">
            {["01", "02", "03", "04", "05"].map((n) => (
              <span
                key={n}
                data-trap-label
                className="mono pointer-events-none absolute top-0 left-0 text-signal opacity-0"
              >
                {n}
              </span>
            ))}
          </div>
        </figure>
        <div
          ref={column}
          aria-hidden="true"
          className="hidden lg:col-start-2 lg:row-start-1 lg:block lg:h-0 lg:self-start"
        />

        <div
          ref={cloud}
          className="relative z-1 flex justify-center pt-[25vh] pb-[12vh] lg:col-span-full lg:row-start-2 lg:pt-[75vh] lg:pb-[max(48px,calc(50vh-240px))]"
        >
          <div
            ref={cloudCopy}
            data-stop="center"
            className="halo-dark flex max-w-[40rem] flex-col items-center gap-5 text-center"
          >
            <h2 className="text-[clamp(2.2rem,4.6vw,3.8rem)] leading-none font-medium tracking-[-.045em] text-balance">
              A ~6 MB Rust binary. That&apos;s all it takes.
            </h2>
            <p className="max-w-[34em] text-[17px] text-mist">
              tokensink is free and open source: a lightweight, stateless binary that hooks into the
              infrastructure you already run. Point scanner traffic at it from Caddy, Nginx, Traefik
              or Cloudflare and it does the rest.
            </p>
            <div className="mt-2 flex flex-wrap justify-center gap-x-[18px] gap-y-2">
              <Button href={links.github} variant="invert">
                <GitHubIcon />
                View on GitHub
              </Button>
              <Button href={links.docs} variant="line">
                Read the docs →
              </Button>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

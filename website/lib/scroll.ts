// Scroll geometry shared by the globe film and the guided link glide.
//
// On desktop each chapter's text is pinned to the middle of the screen while its block scrolls past
// (sticky at 50vh, pulled up by half its height). On phones the globe sits in a strip across the top
// 40% of the screen, so a chapter is "on" when its text is centred in the 60% below.

export const isDesktop = () => window.matchMedia("(min-width: 960px)").matches;
export const prefersReducedMotion = () =>
  window.matchMedia("(prefers-reduced-motion: reduce)").matches;

const pageTop = (el: Element) => el.getBoundingClientRect().top + window.scrollY;

/** The scroll range over which a `data-stop="pin"` chapter's text holds still. */
export function holdRange(block: HTMLElement): [number, number] {
  const text = block.firstElementChild as HTMLElement;
  const vh = window.innerHeight;
  const top = pageTop(block) + (parseFloat(getComputedStyle(block).paddingTop) || 0);
  const h = text.offsetHeight;
  if (!isDesktop()) {
    const y = top + h / 2 - vh * 0.7;
    return [y, y];
  }
  return [top - vh / 2, pageTop(block) + block.offsetHeight - h - vh / 2];
}

/** Where the page should scroll to show a stop: a pinned chapter's text, or an element centred. */
export function stopY(el: HTMLElement) {
  if (el.dataset.stop === "pin") return holdRange(el)[0];
  const r = el.getBoundingClientRect();
  return r.top + window.scrollY + r.height / 2 - window.innerHeight / 2;
}

export const maxScroll = () => document.documentElement.scrollHeight - window.innerHeight;

/** Scrolls to `to` with a cosine ease. Returns a function that stops it. */
export function animateScroll(to: number, ms: number, onDone: () => void) {
  const html = document.documentElement;
  const from = window.scrollY;
  const t0 = performance.now();
  let raf = 0;
  html.style.scrollBehavior = "auto";
  const tick = (now: number) => {
    const k = Math.min(1, (now - t0) / ms);
    window.scrollTo(0, from + ((to - from) * (1 - Math.cos(Math.PI * k))) / 2);
    if (k < 1) raf = requestAnimationFrame(tick);
    else {
      html.style.scrollBehavior = "";
      onDone();
    }
  };
  raf = requestAnimationFrame(tick);
  return () => {
    cancelAnimationFrame(raf);
    html.style.scrollBehavior = "";
  };
}

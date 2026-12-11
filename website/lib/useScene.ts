"use client";

import { useEffect, useRef, useState, type RefObject } from "react";

type Scene = { dispose(): void };

/**
 * Loads and mounts a three.js scene after the page has painted, so its code stays off the critical
 * path. Given `near`, it waits until that element is within a screen of the viewport.
 * `supported` turns false where WebGL is unavailable.
 */
export function useScene<S extends Scene>(
  mount: () => Promise<S | null>,
  near?: RefObject<Element | null>,
) {
  const scene = useRef<S | null>(null);
  const [supported, setSupported] = useState(true);
  const mountRef = useRef(mount);

  useEffect(() => {
    let cancelled = false;
    const start = async () => {
      const s = await mountRef.current();
      if (cancelled) s?.dispose();
      else if (s) scene.current = s;
      else setSupported(false);
    };

    let io: IntersectionObserver | undefined;
    if (near?.current) {
      io = new IntersectionObserver(
        (entries) => {
          if (!entries.some((e) => e.isIntersecting)) return;
          io?.disconnect();
          void start();
        },
        { rootMargin: "100% 0px" },
      );
      io.observe(near.current);
    } else {
      void start();
    }

    return () => {
      cancelled = true;
      io?.disconnect();
      scene.current?.dispose();
      scene.current = null;
    };
  }, [near]);

  return { scene, supported };
}

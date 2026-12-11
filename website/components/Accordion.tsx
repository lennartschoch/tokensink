"use client";

import { useId, useState, type ReactNode } from "react";
import { Chevron } from "./icons";

export type AccordionItem = { title: string; meta?: string; body: ReactNode };

type Props = {
  items: AccordionItem[];
  /** Show 01, 02, … before each title. */
  numbered?: boolean;
  /** Called with the open item's index, or -1 when all are closed. */
  onChange?: (open: number) => void;
};

/** Collapsible rows on the dark background, one open at a time. */
export function Accordion({ items, numbered = false, onChange }: Props) {
  const [open, setOpen] = useState(-1);
  const id = useId();
  const toggle = (i: number) => {
    const next = open === i ? -1 : i;
    setOpen(next);
    onChange?.(next);
  };

  return (
    <div className="border-t border-paper">
      {items.map((item, i) => {
        const isOpen = open === i;
        return (
          <div
            key={item.title}
            className="group border-b border-line"
            data-open={isOpen || undefined}
          >
            <h3>
              <button
                type="button"
                aria-expanded={isOpen}
                aria-controls={`${id}-${i}`}
                onClick={() => toggle(i)}
                className="flex min-h-11 w-full cursor-pointer items-center gap-4 py-4 text-left"
              >
                {numbered && (
                  <span className="mono w-[2.2em] flex-none text-signal">
                    {String(i + 1).padStart(2, "0")}
                  </span>
                )}
                <span className="mr-auto flex flex-wrap items-baseline gap-x-3.5 gap-y-1">
                  <strong className="text-[17px] font-medium tracking-[-.01em] underline-offset-4 group-hover:underline">
                    {item.title}
                  </strong>
                  {item.meta && <span className="mono text-mist">{item.meta}</span>}
                </span>
                <Chevron className="size-4 flex-none text-mist transition-transform duration-300 group-data-open:rotate-180" />
              </button>
            </h3>
            {/* animating grid rows from 0fr to 1fr slides the panel open to its natural height */}
            <div
              id={`${id}-${i}`}
              aria-hidden={!isOpen}
              inert={!isOpen || undefined}
              className="invisible grid grid-rows-[0fr] opacity-0 transition-[grid-template-rows,opacity,visibility] duration-[380ms] ease-[cubic-bezier(.2,.7,.2,1)] group-data-open:visible group-data-open:grid-rows-[1fr] group-data-open:opacity-100 motion-reduce:transition-none"
            >
              <div className={`overflow-hidden ${numbered ? "pl-[49px] max-[520px]:pl-0" : ""}`}>
                <div className="max-w-[34em] pb-[22px] text-[15px] text-mist">{item.body}</div>
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
}

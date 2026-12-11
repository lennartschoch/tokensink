import { faqs, links } from "@/lib/content";
import { Accordion } from "./Accordion";
import { SiteLink } from "./SiteLink";

export function Faq() {
  return (
    <section
      id="faq"
      aria-labelledby="faq-title"
      className="border-t border-line bg-ink py-24 text-paper lg:py-32"
    >
      <div className="wrap grid grid-cols-1 gap-x-16 gap-y-10 lg:grid-cols-[minmax(0,5fr)_minmax(0,6fr)]">
        <div className="flex max-w-[30rem] flex-col gap-[18px] lg:sticky lg:top-24 lg:self-start">
          <h2
            id="faq-title"
            className="text-[clamp(2rem,4.6vw,3.7rem)] leading-none font-medium tracking-[-.045em] text-balance"
          >
            Questions, answered.
          </h2>
          <p className="text-[17px] text-mist">
            The short version. The docs go deeper on setup, fingerprinting and every trap.
          </p>
          <SiteLink
            href={`${links.docs}/faq`}
            className="text-sm text-paper underline underline-offset-4 hover:text-mist"
          >
            Read the full FAQ →
          </SiteLink>
        </div>
        <Accordion items={faqs.map((f) => ({ title: f.question, body: f.answer }))} />
      </div>
    </section>
  );
}

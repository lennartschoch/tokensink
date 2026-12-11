import { Mark } from "./icons";

export function Brand({
  small = false,
  inverted = false,
}: {
  small?: boolean;
  inverted?: boolean;
}) {
  return (
    <a
      href="#top"
      aria-label="tokensink home"
      className={`flex items-center gap-[9px] no-underline ${inverted ? "text-paper" : "text-ink"}`}
    >
      <Mark inverted={inverted} className={small ? "size-[22px]" : "size-[27px]"} />
      <span
        className={`font-display leading-none font-medium tracking-[-.04em] ${small ? "text-[15px]" : "text-lg"}`}
      >
        tokensink
      </span>
    </a>
  );
}

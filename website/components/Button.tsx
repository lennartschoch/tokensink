import { SiteLink, type SiteLinkProps } from "./SiteLink";

const variants = {
  primary: "border-ink bg-ink text-paper hover:bg-[#2b2b2e]",
  outline: "border-ink bg-paper text-ink",
  invert: "border-paper bg-paper text-ink hover:bg-[#e9e9ea]",
  line: "border-[#3a3b3f] bg-ink/60 text-paper hover:border-paper",
};
const sizes = {
  md: "gap-2.5 px-5 py-[13px] text-sm",
  sm: "gap-2.5 px-[15px] py-[9px] text-[13px]",
  icon: "size-[42px] justify-center",
};

type Props = SiteLinkProps & { variant?: keyof typeof variants; size?: keyof typeof sizes };

/** A pill-shaped link. */
export function Button({
  variant = "outline",
  size = "md",
  className = "",
  children,
  ...props
}: Props) {
  return (
    <SiteLink
      className={`inline-flex items-center rounded-full border leading-none font-medium no-underline transition-colors [text-shadow:none] ${variants[variant]} ${sizes[size]} ${className}`}
      {...props}
    >
      {children}
    </SiteLink>
  );
}

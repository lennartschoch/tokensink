import type { Metadata, Viewport } from "next";
import { Geist, Geist_Mono, Unbounded } from "next/font/google";
import type { ReactNode } from "react";
import { description, siteName, siteUrl } from "@/lib/site";
import "./globals.css";

const geist = Geist({ subsets: ["latin"], variable: "--font-geist" });
const geistMono = Geist_Mono({ subsets: ["latin"], variable: "--font-geist-mono" });
const unbounded = Unbounded({ subsets: ["latin"], weight: "500", variable: "--font-unbounded" });

export const metadata: Metadata = {
  // origin only: Next adds the base path to generated files such as the social image itself
  metadataBase: new URL(new URL(siteUrl).origin),
  title: siteName,
  description,
  applicationName: siteName,
  authors: [{ name: "Lennart Schoch" }],
  // pages set their own title and description; these fill in the rest of every social card
  openGraph: { siteName, type: "website", locale: "en_US" },
  twitter: { card: "summary_large_image" },
};

export const viewport: Viewport = {
  themeColor: "#ffffff",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html
      lang="en"
      className={`${geist.variable} ${geistMono.variable} ${unbounded.variable}`}
      suppressHydrationWarning
    >
      <body>{children}</body>
    </html>
  );
}

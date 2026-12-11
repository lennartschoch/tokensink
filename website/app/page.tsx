import type { Metadata } from "next";
import { DarkNav } from "@/components/DarkNav";
import { Faq } from "@/components/Faq";
import { Film } from "@/components/Film";
import { Footer } from "@/components/Footer";
import { Hero } from "@/components/Hero";
import { ScrollGuide } from "@/components/ScrollGuide";
import { faqs, links } from "@/lib/content";
import { description, siteName, siteUrl, tagline } from "@/lib/site";

const title = `${siteName}: open-source deception for AI pentest agents`;

export const metadata: Metadata = {
  title,
  description,
  alternates: { canonical: `${siteUrl}/` },
  openGraph: {
    siteName,
    type: "website",
    locale: "en_US",
    title: `${siteName}: ${tagline}`,
    description,
    url: `${siteUrl}/`,
  },
};

// what search engines and assistants read about the page: the software, and the FAQ below
const structuredData = {
  "@context": "https://schema.org",
  "@graph": [
    {
      "@type": "SoftwareApplication",
      name: siteName,
      description,
      url: `${siteUrl}/`,
      applicationCategory: "SecurityApplication",
      operatingSystem: "Linux, macOS",
      license: [
        "https://opensource.org/license/mit",
        "https://www.apache.org/licenses/LICENSE-2.0",
      ],
      isAccessibleForFree: true,
      offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
      sameAs: [links.github],
    },
    {
      "@type": "FAQPage",
      mainEntity: faqs.map((f) => ({
        "@type": "Question",
        name: f.question,
        acceptedAnswer: { "@type": "Answer", text: f.answer },
      })),
    },
  ],
};

export default function Home() {
  return (
    <>
      <script
        type="application/ld+json"
        // escape "<" so the JSON can never close the script tag
        dangerouslySetInnerHTML={{
          __html: JSON.stringify(structuredData).replace(/</g, "\\u003c"),
        }}
      />
      <DarkNav />
      <main>
        <Hero />
        <Film />
        <Faq />
      </main>
      <Footer />
      <ScrollGuide />
    </>
  );
}

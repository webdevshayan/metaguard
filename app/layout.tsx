import type { Metadata } from "next";
import "./globals.css";
import { SITE_URL } from "@/lib/site-url";

export const metadata: Metadata = {
  metadataBase: new URL(SITE_URL),
  title: "MetaGuard — tell AI bots from humans, with verifiable receipts",
  description:
    "An API + middleware that tells site owners AI bots from humans: one call returns a verdict, a confidence score, and a verifiable receipt your SDK can check offline.",
  alternates: { canonical: "/" },
  openGraph: {
    type: "website",
    siteName: "MetaGuard",
    title: "MetaGuard — tell AI bots from humans, with verifiable receipts",
    description:
      "One API call returns a verdict, a confidence score, and a verifiable receipt your SDK can check offline. Free 10k verifications/day.",
    url: "/",
  },
  twitter: {
    card: "summary",
    title: "MetaGuard — tell AI bots from humans, with verifiable receipts",
    description:
      "One API call returns a verdict, a confidence score, and a verifiable receipt your SDK can check offline.",
  },
};

const jsonLd = {
  "@context": "https://schema.org",
  "@graph": [
    {
      "@type": "WebSite",
      name: "MetaGuard",
      url: SITE_URL,
      description:
        "An API + middleware that tells site owners AI bots from humans, with verifiable receipts.",
    },
    {
      "@type": "SoftwareApplication",
      name: "MetaGuard",
      url: SITE_URL,
      description:
        "Bot-vs-human verification API: verdict, confidence score and a verifiable receipt your SDK can check offline.",
    },
  ],
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="antialiased">
      <body className="min-h-screen bg-zinc-950 text-zinc-100">
        <script
          type="application/ld+json"
          dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd) }}
        />
        {children}
      </body>
    </html>
  );
}

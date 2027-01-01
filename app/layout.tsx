import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "MetaGuard — tell AI bots from humans, with verifiable receipts",
  description:
    "A reverse business: an API + middleware that tells site owners AI bots from humans for you: scheduled checks, text/pixel diff detection, captcha-aware, sessions that survive cold starts.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="antialiased">
      <body className="min-h-screen bg-zinc-950 text-zinc-100">{children}</body>
    </html>
  );
}

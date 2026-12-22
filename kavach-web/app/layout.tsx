import type { Metadata } from "next";
import { Plus_Jakarta_Sans, JetBrains_Mono } from "next/font/google";
import "./globals.css";

const plusJakarta = Plus_Jakarta_Sans({
  subsets: ["latin"],
  variable: "--font-jakarta",
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-mono",
  display: "swap",
});

export const metadata: Metadata = {
  title: "Kavach AI — Deterministic AST Speed + AI Exploitability Triage",
  description:
    "16ms offline-first AST/taint scanning paired with an optional Stage 2 AI Triage Judge that verifies code context to filter false positives before they hit your PRs.",
  icons: {
    icon: "/favicon.svg",
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className={`dark ${plusJakarta.variable} ${jetbrainsMono.variable}`}>
      <body className="bg-[#040714] text-[#F8FAFC] min-h-screen font-sans antialiased selection:bg-sky-500/25 selection:text-sky-200">
        {children}
      </body>
    </html>
  );
}

import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import { SHELL_INIT_SCRIPT } from "@/components/shell/theme-switch";
import "./globals.css";

// next/font downloads the files at build time and serves them from this app: self-hosted, no third-party request.
const inter = Inter({ subsets: ["latin"], variable: "--font-inter", display: "swap" });
const jetbrainsMono = JetBrains_Mono({ subsets: ["latin"], variable: "--font-jetbrains-mono", display: "swap" });

export const metadata: Metadata = {
  title: { default: "Qaphela", template: "%s · Qaphela" },
  description: "Web application security scanner.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${inter.variable} ${jetbrainsMono.variable}`} suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: SHELL_INIT_SCRIPT }} />
      </head>
      <body>{children}</body>
    </html>
  );
}

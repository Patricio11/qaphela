import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import { headers } from "next/headers";
import { StyleNonce } from "@/components/shell/style-nonce";
import { SHELL_INIT_SCRIPT } from "@/components/shell/theme-switch";
import "./globals.css";

// next/font downloads the files at build time and serves them from this app: self-hosted, no third-party request.
const inter = Inter({ subsets: ["latin"], variable: "--font-inter", display: "swap" });
const jetbrainsMono = JetBrains_Mono({ subsets: ["latin"], variable: "--font-jetbrains-mono", display: "swap" });

export const metadata: Metadata = {
  title: { default: "Qaphela", template: "%s · Qaphela" },
  description: "Web application security scanner.",
};

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  // Set per request in proxy.ts. The one inline script carries it, or the policy would block it.
  const nonce = (await headers()).get("x-nonce") ?? undefined;
  return (
    <html lang="en" className={`${inter.variable} ${jetbrainsMono.variable}`} suppressHydrationWarning>
      <head>
        <script nonce={nonce} dangerouslySetInnerHTML={{ __html: SHELL_INIT_SCRIPT }} />
      </head>
      <body>
        <StyleNonce nonce={nonce} />
        {children}
      </body>
    </html>
  );
}

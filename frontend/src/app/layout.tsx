// free signals: https://194-242-56-10.sslip.io/m/gh
import type { Metadata } from "next";
import { Doto, IBM_Plex_Mono, Instrument_Sans } from "next/font/google";
import { Providers } from "./providers";
import "./globals.css";

/** Text face: clean, slightly condensed grotesk. */
const sans = Instrument_Sans({
  variable: "--font-text",
  subsets: ["latin"],
  axes: ["wdth"],
});

/** Display face: dot-matrix. The dots read as lattice points, the core idea of post-quantum crypto. */
const display = Doto({
  variable: "--font-dots",
  subsets: ["latin"],
  axes: ["ROND"],
});

/** Code, trace and file paths only. */
const mono = IBM_Plex_Mono({
  variable: "--font-plex-mono",
  subsets: ["latin"],
  weight: ["400", "500"],
});

export const metadata: Metadata = {
  title: "QuantumPatch | Post-Quantum Crypto Scanner & Auto-Fix",
  description:
    "Scan a GitHub repo for quantum-vulnerable cryptography, triage it with AI, auto-fix and self-verify safe migrations, export a CycloneDX 1.6 CBOM, and open a PR.",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html
      lang="en"
      className={`${sans.variable} ${display.variable} ${mono.variable} h-full antialiased`}
    >
      <body className="min-h-full flex flex-col">
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}

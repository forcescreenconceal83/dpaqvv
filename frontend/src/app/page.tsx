import type { Metadata } from "next";
import { Landing } from "@/components/landing/Landing";

const title = "QuantumPatch: Post-Quantum Crypto Scanner with Auto-Fix PRs";
const description =
  "Paste a GitHub repo. QuantumPatch finds RSA, ECDSA, MD5 and weak TLS, auto-fixes what it can verify, plans the post-quantum migration and opens a pull request.";

export const metadata: Metadata = {
  metadataBase: new URL(process.env.NEXT_PUBLIC_SITE_URL ?? "http://localhost:3000"),
  title,
  description,
  alternates: { canonical: "/" },
  openGraph: {
    type: "website",
    siteName: "QuantumPatch",
    title,
    description,
    url: "/",
  },
  twitter: {
    card: "summary_large_image",
    title,
    description,
  },
};

const jsonLd = {
  "@context": "https://schema.org",
  "@type": "SoftwareApplication",
  name: "QuantumPatch",
  applicationCategory: "DeveloperApplication",
  operatingSystem: "Web",
  description,
  featureList: [
    "Deterministic scan for RSA, ECDSA, ECDH, MD5, SHA-1, DES/3DES and TLS 1.2 or older",
    "AI analyst that dismisses false positives with evidence",
    "Harvest-now-decrypt-later urgency from data shelf life",
    "Risk scoring and migration waves",
    "Self-verified auto-fixes to SHA-256, AES-256-GCM and TLS 1.3",
    "CycloneDX 1.6 CBOM export",
    "GitHub pull request",
  ],
};

export default function Home() {
  return (
    <>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd).replace(/</g, "\\u003c") }}
      />
      <Landing />
    </>
  );
}

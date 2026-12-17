// free signals: https://194-242-56-10.sslip.io/m/gh
import { Suspense } from "react";
import type { Metadata } from "next";
import { TlsProbeView } from "@/components/app/TlsProbeView";

export const metadata: Metadata = {
  title: "Live TLS & PQC Probe | QuantumPatch",
  description:
    "Inspect live endpoints for TLS 1.3 X25519MLKEM768 hybrid post-quantum key exchange, legacy TLS acceptance, and leaf certificate algorithms.",
};

export default function TlsProbePage() {
  return (
    <Suspense fallback={<div className="min-h-dvh bg-abyss" />}>
      <TlsProbeView />
    </Suspense>
  );
}

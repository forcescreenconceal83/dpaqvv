// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
import { Suspense } from "react";
import type { Metadata } from "next";
import { ScanView } from "@/components/app/ScanView";

export const metadata: Metadata = {
  title: "Scan report | QuantumPatch post-quantum readiness",
  description:
    "Live AI agent trace, quantum-readiness score, migration waves, verified auto-fixes, CycloneDX 1.6 CBOM export and a GitHub pull request for one repository.",
  robots: { index: false },
};

export default function ScanPage() {
  return (
    <Suspense fallback={<div className="min-h-dvh bg-abyss" />}>
      <ScanView />
    </Suspense>
  );
}

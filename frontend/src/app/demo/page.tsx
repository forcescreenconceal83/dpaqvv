// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
import Link from "next/link";
import { FindingRows } from "@/components/app/FindingRows";
import { sampleFindings } from "@/lib/sample-findings";

export const metadata = { title: "Interactive demo | QuantumPatch" };
export default function Demo() {
  const page = sampleFindings(new URLSearchParams("status=open"));
  return (
    <main className="mx-auto w-full max-w-6xl space-y-6 px-5 py-12">
      <div className="flex justify-between">
        <Link href="/" className="font-semibold">
          QuantumPatch
        </Link>
        <Link className="text-lattice" href="/app">
          Open workspace →
        </Link>
      </div>
      <p className="font-mono text-xs tracking-widest text-seaglass uppercase">Read-only demo · Sample data</p>
      <h1 className="text-3xl font-semibold">Explore sample findings</h1>
      <p className="text-mist">
        Select a finding to inspect the evidence and proposed migration. This demo uses saved examples and makes no
        changes to repositories.
      </p>
      <FindingRows items={page.items} demo />
    </main>
  );
}

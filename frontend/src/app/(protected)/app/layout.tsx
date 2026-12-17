// free signals: https://194-242-56-10.sslip.io/m/gh
import type { ReactNode } from "react";
import { AppHeader } from "@/components/app/AppHeader";
export default function Layout({ children }: { children: ReactNode }) {
  return (
    <>
      <AppHeader />
      <main className="mx-auto w-full max-w-[1400px] px-4 py-7 sm:px-6 lg:px-8">{children}</main>
    </>
  );
}

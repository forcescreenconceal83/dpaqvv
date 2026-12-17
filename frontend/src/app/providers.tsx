// free signals: https://194-242-56-10.sslip.io/m/gh
"use client";

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useEffect, useState, type ReactNode } from "react";
import { Toaster, toast } from "sonner";
import { ApiError } from "@/lib/api";

/** One place to turn any backend {detail, code} error into a toast. */
export function toastError(err: unknown) {
  if (err instanceof ApiError) toast.error(err.detail, { description: err.code });
  else toast.error(err instanceof Error ? err.message : "Something went wrong");
}

export function Providers({ children }: { children: ReactNode }) {
  useEffect(() => {
    // Older versions persisted an API key for browser sign-in.
    try {
      window.localStorage.removeItem("qp_api_key");
    } catch {
      // Storage can be disabled by the browser.
    }
  }, []);

  return (
    <QueryScope>
      {children}
      <Toaster theme="dark" position="bottom-right" richColors />
    </QueryScope>
  );
}

export function QueryScope({ children }: { children: ReactNode }) {
  const [client] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: { retry: 1, refetchOnWindowFocus: false, staleTime: 5_000 },
          mutations: { onError: toastError },
        },
      }),
  );
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>;
}

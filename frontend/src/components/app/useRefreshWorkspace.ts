// free signals: https://194-242-56-10.sslip.io/m/gh
"use client";
import { useQueryClient } from "@tanstack/react-query";
export function useRefreshWorkspace() {
  const qc = useQueryClient();
  function invalidateAll() {
    for (const key of [
      "portfolio",
      "current-org",
      "repos",
      "suppressions",
      "tls-endpoints",
      "api-keys",
      "scans",
      "org-findings",
      "llm-settings",
    ])
      void qc.invalidateQueries({ queryKey: [key] });
  }
  return invalidateAll;
}

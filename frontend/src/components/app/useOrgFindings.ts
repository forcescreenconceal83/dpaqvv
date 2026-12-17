import { useQuery } from "@tanstack/react-query";
import { normalizeFinding, request, USE_MOCK, api } from "@/lib/api";
import type { FindingsPage } from "@/lib/findings";
import { sampleFindings } from "@/lib/sample-findings";

export function useOrgFindings(query: string) {
  return useQuery({
    queryKey: ["org-findings", query],
    staleTime: 0,
    queryFn: async ({ signal }) => {
      if (USE_MOCK)
        return sampleFindings(
          new URLSearchParams(query),
          (await api.listSuppressions()).map((s) => s.fingerprint),
        );
      const page = await request<FindingsPage>("/api/findings?" + query, { signal });
      return { ...page, items: page.items.map((f) => ({ ...f, ...normalizeFinding(f) })) };
    },
  });
}

// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useEffect } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { getSession, getSetupStatus, logout } from "@/lib/auth";
import { notifySessionChange, onSessionChange } from "@/lib/session-events";
import { SESSION_INVALID } from "@/lib/http";

const sessionKey = ["auth", "session"] as const;

export function useSession() {
  const client = useQueryClient();
  useEffect(() => {
    // Recheck the cookie instead of trusting a late 401 from an older request.
    const reset = () => void client.resetQueries({ queryKey: sessionKey });
    window.addEventListener(SESSION_INVALID, reset);
    const unsubscribe = onSessionChange(reset);
    return () => {
      window.removeEventListener(SESSION_INVALID, reset);
      unsubscribe();
    };
  }, [client]);

  return useQuery({
    queryKey: sessionKey,
    queryFn: ({ signal }) => getSession(signal),
    retry: false,
    retryOnMount: false,
    networkMode: "always",
    gcTime: 0,
    staleTime: 0,
    refetchOnWindowFocus: "always",
  });
}

export function useSetupStatus(enabled = true) {
  return useQuery({
    queryKey: ["auth", "setup-status"],
    queryFn: ({ signal }) => getSetupStatus(signal),
    enabled,
    retry: false,
    retryOnMount: false,
    networkMode: "always",
    gcTime: 0,
    staleTime: 0,
  });
}

export function useLogout() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: logout,
    networkMode: "always",
    onSuccess: async () => {
      await client.cancelQueries({ queryKey: sessionKey });
      client.setQueryData(sessionKey, null);
      notifySessionChange();
    },
  });
}

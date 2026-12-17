// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"use client";

import { useEffect, useEffectEvent } from "react";
import { takeEmailToken } from "@/lib/email-link";

/** Consume each email fragment once, even with React Strict Mode's extra effect mount. */
export function useEmailToken(onToken: (token: string | null) => void) {
  const receive = useEffectEvent(onToken);
  useEffect(() => {
    let active = true;
    const read = () => receive(takeEmailToken(window));
    queueMicrotask(() => { if (active) read(); });
    window.addEventListener("hashchange", read);
    return () => {
      active = false;
      window.removeEventListener("hashchange", read);
    };
  }, []);
}

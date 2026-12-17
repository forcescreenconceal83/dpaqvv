// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useSyncExternalStore } from "react";

const TARGET = Date.UTC(2035, 0, 1);

const subscribe = (cb: () => void) => {
  const id = window.setInterval(cb, 1000);
  return () => window.clearInterval(id);
};
const getSecond = () => Math.floor(Date.now() / 1000);
const getServer = () => null;

const pad = (n: number, w = 2) => String(n).padStart(w, "0");

/** Live countdown to 1 Jan 2035. Renders a stable placeholder on the server. */
export function Countdown() {
  const now = useSyncExternalStore(subscribe, getSecond, getServer);
  const left = now === null ? null : Math.max(0, TARGET / 1000 - now);
  const d = left === null ? "----" : String(Math.floor(left / 86400));
  const h = left === null ? "--" : pad(Math.floor((left % 86400) / 3600));
  const m = left === null ? "--" : pad(Math.floor((left % 3600) / 60));
  const s = left === null ? "--" : pad(left % 60);

  return (
    <p className="lp-countdown">
      <span className="lp-countdown__value" aria-hidden>
        {d}
        <small>d</small> {h}
        <small>h</small> {m}
        <small>m</small> {s}
        <small>s</small>
      </span>
      <span className="sr-only">{left === null ? "" : `${d} days`}</span>
      <span className="lp-countdown__label">until 2035, when NIST IR 8547 disallows RSA and ECC</span>
    </p>
  );
}

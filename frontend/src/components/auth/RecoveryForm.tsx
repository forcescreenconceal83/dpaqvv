// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useState, type FormEvent, type ReactNode } from "react";
import Link from "next/link";
import { ApiError } from "@/lib/http";
import { SubmitButton, link } from "./AuthFields";

export function RecoveryForm({ action, children, submit }: {
  action: string;
  children?: ReactNode;
  submit: (form: FormData) => Promise<void>;
}) {
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    setError("");
    setPending(true);
    try {
      await submit(new FormData(event.currentTarget));
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Something went wrong. Please try again.");
    } finally {
      setPending(false);
    }
  }

  return (
    <form method="post" onSubmit={handleSubmit} aria-busy={pending} className="mt-7">
      <fieldset disabled={pending} className="space-y-5 text-sm font-medium">
        {children}
        {error && <p role="alert" className="text-breach">{error}</p>}
        <SubmitButton pending={pending} action={action} />
      </fieldset>
    </form>
  );
}

export function RecoveryLink({ href, children }: { href: string; children: ReactNode }) {
  return <Link className={link + " mt-6 self-start"} href={href}>{children}</Link>;
}

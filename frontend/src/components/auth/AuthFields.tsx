// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useState, type ReactNode } from "react";
import Link from "next/link";
import { ArrowRight, Eye, EyeOff, LoaderCircle } from "lucide-react";
import { LogoMark } from "@/components/app/AppHeader";

export const field = "mt-2 block h-12 w-full rounded-md border border-mist/60 bg-abyss-2 px-3 text-base text-vellum caret-lattice outline-none focus:border-lattice focus:ring-1 focus:ring-lattice";
export const link = "font-medium text-lattice underline-offset-4 hover:underline";

export function AuthScreen({ heading, description, children }: {
  heading: string;
  description: string;
  children: ReactNode;
}) {
  return (
    <main className="mx-auto flex min-h-dvh w-full max-w-[30rem] flex-col justify-center px-6 py-10 sm:px-10">
      <Link href="/" className="mb-10 flex w-fit items-center gap-2 text-lg font-semibold tracking-tight">
        <LogoMark size={30} />
        <span>Quantum<span className="text-lattice">Patch</span></span>
      </Link>
      <h1 className="break-words text-3xl font-semibold tracking-tight">{heading}</h1>
      <p className="mt-2 text-pretty break-words text-mist">{description}</p>

      {children}
    </main>
  );
}

export function EmailField() {
  return (
    <label className="block">
      Email address
      <input className={field} type="email" name="email" autoComplete="username"
        autoCapitalize="none" spellCheck={false} required maxLength={320} />
    </label>
  );
}

export function PasswordField({ creating, label = "Password", name = "password", helpLink }: {
  creating: boolean;
  label?: string;
  name?: string;
  helpLink?: ReactNode;
}) {
  const [visible, setVisible] = useState(false);
  return (
    <div>
      <div className="flex flex-wrap justify-between gap-2">
        <label htmlFor={name}>{label}</label>
        {helpLink}
      </div>
      <div className="relative">
        <input
          className={field + " pr-12"}
          id={name}
          name={name}
          type={visible ? "text" : "password"}
          required
          minLength={creating ? 12 : undefined}
          maxLength={creating ? 256 : 1024}
          autoComplete={creating ? "new-password" : "current-password"}
          autoCapitalize="none"
          spellCheck={false}
          aria-describedby={creating ? "password-help" : undefined}
        />
        <button
          type="button"
          onClick={() => setVisible(!visible)}
          aria-label={`${visible ? "Hide" : "Show"} ${label.toLowerCase()}`}
          className="absolute inset-y-0 right-0 grid w-12 place-items-center rounded-md text-mist hover:text-vellum"
        >
          {visible ? <EyeOff size={19} /> : <Eye size={19} />}
        </button>
      </div>
      {creating && (
        <p id="password-help" className="mt-2 font-normal text-mist">
          Use 12–256 characters. Avoid common passwords and your email address.
        </p>
      )}
    </div>
  );
}

export function SubmitButton({ pending, action }: { pending: boolean; action: string }) {
  return (
    <button type="submit" className="flex min-h-12 w-full items-center justify-center gap-2 rounded-md bg-brass px-4 text-base font-semibold text-abyss hover:brightness-110 disabled:opacity-70">
      {pending ? <LoaderCircle size={18} className="animate-spin motion-reduce:animate-none" /> : null}
      {pending ? "Please wait…" : action}
      {!pending && <ArrowRight size={18} />}
    </button>
  );
}

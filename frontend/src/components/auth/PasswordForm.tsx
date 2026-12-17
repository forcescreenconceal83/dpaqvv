// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useContext, useState, type FormEvent } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { AuthScreen, EmailField, PasswordField, SubmitButton, field, link } from "./AuthFields";
import { authenticate } from "@/lib/auth";
import { githubError, safeNext, type AuthEntry } from "@/lib/auth-routing";
import { notifySessionChange } from "@/lib/session-events";
import { ApiError } from "@/lib/http";
import { GitHubButton } from "./GitHubButton";
import { AuthOptions } from "./SessionGate";

const copy = {
  "/setup": {
    heading: "Set up QuantumPatch",
    description: "Create the first administrator account. You’ll own the default organization.",
    action: "Create administrator account",
  },
  "/login": {
    heading: "Sign in",
    description: "Access your repositories, scans and findings.",
    action: "Sign in",
  },
  "/signup": {
    heading: "Create your account",
    description: "Start a new organization to scan your repositories.",
    action: "Create account",
  },
};

export function PasswordForm({ entry }: { entry: AuthEntry }) {
  const options = useContext(AuthOptions);
  const params = useSearchParams();
  const callbackError = githubError(params.get("error"));
  const next = params.get("error") === "github_not_linked" ? "/settings/account" : safeNext(params.get("next"));
  const query = "?next=" + encodeURIComponent(next);
  const creating = entry !== "/login";
  const { heading, description, action } = copy[entry];
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [showLogin, setShowLogin] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const form = new FormData(event.currentTarget);
    setPending(true);
    setError("");
    setShowLogin(false);
    try {
      await authenticate(entry, form);
      // Discard any cached pages from the previous account.
      notifySessionChange();
      window.location.replace(next);
      return;
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.code === "ALREADY_SET_UP" || err.code === "SIGNUP_INVITE_ONLY") {
          window.location.replace("/login" + query);
          return;
        }
        if (err.code === "SETUP_REQUIRED") {
          window.location.replace("/setup" + query);
          return;
        }
        setShowLogin(err.code === "SESSION_NOT_SAVED" && entry === "/setup");
        setError(err.detail);
      } else {
        setError("Something went wrong. Please try again.");
      }
    }
    setPending(false);
  }

  return (
    <AuthScreen heading={heading} description={description}>
      {callbackError && <p role="alert" className="mt-4 text-sm text-breach">{callbackError}</p>}
      {entry !== "/setup" && options?.providers?.github && <GitHubButton intent="login" next={next} />}
      <form method="post" onSubmit={submit} aria-busy={pending} className="mt-7">
        <fieldset disabled={pending} className="space-y-5 text-sm font-medium">
          {creating && (
            <>
              <label className="block">
                Name <span className="font-normal text-mist">(optional)</span>
                <input className={field} name="name" autoComplete="name" maxLength={200} />
              </label>
              <label className="block">
                Organization <span className="font-normal text-mist">(optional)</span>
                <input className={field} name="org_name" autoComplete="organization" maxLength={120} />
              </label>
            </>
          )}
          <EmailField />
          <PasswordField
            creating={creating}
            helpLink={!creating && <Link className={link} href="/forgot-password">Forgot password?</Link>}
          />
          {error && (
            <p role="alert" className="text-breach">
              {error} {showLogin && <Link className={link} href={"/login" + query}>Sign in</Link>}
            </p>
          )}
          <SubmitButton pending={pending} action={action} />
        </fieldset>
      </form>

      {entry === "/login" && (
        <p className="mt-6 text-center text-sm text-mist">
          {options?.signup_mode === "open" ? (
            <>New to QuantumPatch? <Link className={link} href={"/signup" + query}>Create an account</Link></>
          ) : "Need access? Ask an administrator for an invitation."}
        </p>
      )}
      {entry === "/signup" && (
        <p className="mt-6 text-center text-sm text-mist">
          Already have an account? <Link className={link} href={"/login" + query}>Sign in</Link>
        </p>
      )}
    </AuthScreen>
  );
}

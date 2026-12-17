// free signals: https://194-242-56-10.sslip.io/m/gh
import { expect, type APIRequestContext, type BrowserContext, type Page } from "@playwright/test";

/** The instance's first administrator, created by setup.setup.ts through the /setup page. */
export const ADMIN = {
  name: "Ada Admin",
  org: "Acme",
  email: "admin@example.com",
  password: "correct horse battery staple",
};

/** A browser with no saved session. New contexts in tests otherwise reuse the project's admin session. */
export const SIGNED_OUT = { cookies: [], origins: [] };

/** The sign-in form's own error (Next.js also renders a hidden route announcer with role="alert"). */
export function formError(page: Page) {
  return page.locator("form").getByRole("alert");
}

/** Fill and submit the sign-in form. */
export async function signIn(page: Page, email: string, password: string) {
  await page.getByLabel("Email address").fill(email);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
}

/** What our web app adds to every write: the CSRF token from the readable qp_csrf cookie. */
export async function csrf(context: BrowserContext): Promise<Record<string, string>> {
  const token = (await context.cookies()).find((cookie) => cookie.name === "qp_csrf")?.value;
  expect(token, "signed in (qp_csrf cookie present)").toBeTruthy();
  return { "X-CSRF-Token": token! };
}

/** Who the backend thinks this browser is. */
export async function me(request: APIRequestContext) {
  const response = await request.get("/api/auth/me");
  return { status: response.status(), body: response.ok() ? await response.json() : null };
}

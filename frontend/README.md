# QuantumPatch — Web App

Next.js 16.5 · React 19.3 · TypeScript · Tailwind 4 · TanStack Query

Licensed under **AGPL-3.0-only** (see [LICENSE](LICENSE)).

## Run locally

```bash
cd frontend
npm ci
cp .env.example .env.local     # Windows: copy .env.example .env.local
npm run dev                    # http://localhost:3000
```

The browser calls `/api/*` on the frontend origin. Next.js forwards those requests,
including session cookies and live scan events, to `QP_BACKEND_URL` (default
`http://127.0.0.1:8000`). Set this server URL before running `npm run build`
or starting the dev server. Restart development after editing `.env.local`.

This forwarding is for development. The Docker setup at the repository root puts Caddy in
front instead: it sends `/api/*` straight to the backend and sets the visitor's real IP, which
the backend's per-IP sign-in limits rely on. Don't expose `next start` with this forwarding
directly to the internet: it passes a client-sent `X-Forwarded-For` through unchanged.

Set the backend's `QP_PUBLIC_URL` to the browser-facing origin, such as
`http://localhost:3000`. For local HTTP development only, set `QP_COOKIE_SECURE=false`
in the backend. Keep secure cookies enabled on HTTPS deployments.

To work without a backend, set `NEXT_PUBLIC_USE_MOCK=true` in development.
Production builds always use the live API.

Other commands:

```bash
npm test            # authentication and transport tests (Node 24+)
npm run e2e         # end-to-end tests in Chromium (see below)
npx tsc --noEmit    # typecheck
npm run lint        # ESLint
npm run build       # production build
```

## End-to-end tests

`npm run e2e` builds the app, starts the real backend (fresh SQLite database, sign-in required,
no LLM keys) on port 8010 and the production web server on port 3010, then runs the Playwright
tests in `e2e/`: first-run setup, sign-in and sign-out, a live scan of
`github.com/octocat/Hello-World` (needs internet), one-time API key and invitation links, viewer
restrictions and organization switching.

First time on a machine: `npx playwright install chromium`, plus its system libraries
(`sudo npx playwright install-deps chromium` on Linux or WSL). The backend runs with
`backend/.venv/bin/python` if it exists; otherwise set `QP_E2E_PYTHON`.

## Routes

The landing page is public. Before mounting the portfolio, scan report or TLS probe,
the app checks `/api/auth/me`. A 401 triggers a setup check and a redirect to
`/setup` or `/login`. The first administrator can set up the instance once.
New users can register when the backend has `QP_SIGNUP_MODE=open`. Otherwise,
they need an invitation. The backend enforces permissions on every request.

| Route | What |
|---|---|
| `/` | Landing page + scan launcher |
| `/setup` | First administrator and default organization |
| `/login` | Email and password sign-in |
| `/signup` | Create an account and organization when registration is open |
| `/forgot-password` | Request a reset email or get instructions when email is disabled |
| `/reset-password` | Set a new password using the latest emailed link |
| `/verify-email` | Confirm an email address or request another link while signed in |
| `/invite` | Preview an invitation and join with a password, a current session or GitHub |
| `/settings/account` | View account details, verify email and connect or disconnect GitHub |
| `/settings/security` | Set a first password or change an existing password |
| `/settings/sessions` | Review signed-in browsers, revoke one session or sign out everywhere |
| `/settings/members` | View members, manage roles, remove members or leave the organization |
| `/settings/invites` | Create invitations and revoke pending links |
| `/settings/api-keys` | Create integration keys, review usage and revoke access |
| `/scan/[id]` | Live trace, readiness report, findings, auto-fix, CBOM, PR |
| `/tls` | Live TLS 1.3 / hybrid post-quantum key-exchange probe |
| `/app` | Organization portfolio, repositories, suppressions and TLS endpoints |

Reset and verification links carry a single-use token in the URL fragment.
The page removes it from browser history on load. If you refresh before
submitting, reopen the latest link in your email. A password reset signs the
account out on every device.

## Switching organizations

Use the organization menu in the header to switch to another membership.
The current scan closes and the new organization's portfolio opens. The active
organization belongs to the browser session. Tabs sharing that session recheck
it when notified or when they regain focus.

Personal settings stay accessible without an active organization. Changing a
password signs out other browsers. Set a password before disconnecting GitHub
if it is your only sign-in method.

## Organization administration

Open the user menu and select **Members**, **Invitations** or **API keys**.
Every member can view the member list. Owners and admins can manage members,
invitations and API keys. Only owners can grant ownership or change another
owner’s role. An organization must keep at least one owner.

Copy the API key or invitation link before closing the dialog. If email
delivery is disabled, share the link privately with the intended recipient.
Creating another invitation for that address invalidates the previous link.
If you lose an API key, revoke it and create a replacement.

## GitHub sign-in

Register a GitHub OAuth App with the callback URL
`{QP_PUBLIC_URL}/api/auth/github/callback`. Set `GITHUB_OAUTH_CLIENT_ID`
and `GITHUB_OAUTH_CLIENT_SECRET` on the backend only. Restart the backend
and use the frontend origin for the entire sign-in flow. For password login
and OAuth testing, turn off `QP_DEV_MODE` and frontend mocks.

Existing users connect GitHub from **Account** after signing in. Matching
email addresses never link accounts automatically. The sign-in integration
requests profile and email access only. It does not authorize repository access.

Invitation links carry the token in `/invite#token=…`. Reopen the original
email if you cancel GitHub authorization or reload before accepting.

## Layout

| Path | What |
|---|---|
| `src/types.ts` | API contracts — mirrors `backend/app/schemas.py`. **Keep in sync.** |
| `src/lib/api.ts` | Mock/live switch, API methods and SSE + polling trace |
| `src/lib/http.ts` | Same-origin requests, CSRF and API errors |
| `src/lib/mockData.ts` | Mock scan, trace, fix, CBOM and PR data |
| `src/app/providers.tsx` | TanStack Query + sonner; `toastError()` for `{detail, code}` errors |
| `src/app/globals.css` | Palette tokens: brass, lattice, breach, seaglass, abyss, vellum, mist |
| `src/components/app/` | Application screens and panels |
| `src/components/landing/` | Landing page (Three.js / GSAP) |

See [`backend/API_CONTRACT.md`](../backend/API_CONTRACT.md) for the backend API.

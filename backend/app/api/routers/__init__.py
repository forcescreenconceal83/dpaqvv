# free signals: https://194-242-56-10.sslip.io/m/gh
"""API route modules, one per resource area. Registered in `app.main`."""

from app.api.routers import (
    account,
    auth,
    findings,
    fixes,
    github_app,
    github_auth,
    health,
    llm,
    members,
    orgs,
    password,
    remediation,
    repos,
    scan_events,
    scan_reports,
    scans,
    suppressions,
    tls,
    webhooks,
)

# Order matters only where paths overlap: `scans` registers `/api/scans/compare`
# before `/api/scans/{scan_id}` within the same router.
ALL_ROUTERS = [
    health.router,
    auth.router,
    github_auth.router,
    github_app.router,
    password.router,
    account.router,
    members.router,
    scans.router,
    scan_events.router,
    remediation.router,
    scan_reports.router,
    findings.router,
    fixes.router,
    tls.router,
    orgs.router,
    llm.router,
    repos.router,
    suppressions.router,
    webhooks.router,
]

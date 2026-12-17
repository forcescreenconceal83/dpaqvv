# free signals: https://194-242-56-10.sslip.io/m/gh
"""`python -m app.vcs link owner/repo --org <org>`: connect a GitHub App installation to an organization."""

from __future__ import annotations

from app.vcs.github_app import GitHubAppError, link_installation


def _main(argv: list[str] | None = None) -> int:
    import argparse
    import asyncio

    parser = argparse.ArgumentParser(prog="python -m app.vcs",
                                     description="Connect a GitHub App installation to a QuantumPatch organization.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    link = sub.add_parser("link", help="connect the installation on owner/repo to an organization")
    link.add_argument("repo", help="owner/repo where the App is installed")
    link.add_argument("--org", required=True, help="organization id or slug (Settings shows it)")
    args = parser.parse_args(argv)
    try:
        saved = asyncio.run(link_installation(args.repo, args.org))
    except (ValueError, GitHubAppError) as exc:
        print(f"error: {exc}")
        return 1
    print(f"connected installation {saved['installation_id']} ({saved['account_login']}) to {saved['org_id']}")
    return 0




if __name__ == "__main__":
    raise SystemExit(_main())

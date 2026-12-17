# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Pre-warm the offline clone cache for the sample repositories (e.g. before a demo without internet).

    python -m app.scanner.warm                      # the default sample repositories
    python -m app.scanner.warm https://github.com/o/r ...
"""

from __future__ import annotations

import sys
import time

from app.scanner.clone import CloneError, _cache_dir, clone_repo_sync, parse_github_url, remove_clone

# The landing page's sample repositories (frontend/src/lib/mockData.ts PRESET_REPOS), plus DVNA.
# Upstream OWASP projects, so they don't disappear with someone's fork.
DEMO_REPOS = [
    "https://github.com/adeyosemanputra/pygoat",
    "https://github.com/OWASP/NodeGoat",
    "https://github.com/juice-shop/juice-shop",
    "https://github.com/appsecco/dvna",
]


def main(urls: list[str]) -> int:
    failed = 0
    for url in urls:
        t0 = time.perf_counter()
        try:
            path = clone_repo_sync(url, "warm")
            remove_clone(path)
            owner, repo = parse_github_url(url)
            ok = (_cache_dir(owner, repo) / ".git").is_dir()
            print(f"{url:45} {clone_repo_sync.last_source:8} {time.perf_counter() - t0:5.1f}s cached={ok}")
        except CloneError as exc:
            failed += 1
            print(f"{url:45} FAILED   {exc.detail}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:] or DEMO_REPOS))

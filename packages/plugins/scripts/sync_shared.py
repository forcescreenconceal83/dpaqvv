# free signals: https://194-242-56-10.sslip.io/m/gh
"""Sync shared hook scanner and reference guide into each self-contained agent plugin.

Usage:
    python packages/plugins/scripts/sync_shared.py          # copy shared files into claude/, codex/, antigravity/
    python packages/plugins/scripts/sync_shared.py --check  # exit non-zero if any plugin copy has drifted
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

PLUGINS_ROOT = Path(__file__).resolve().parents[1]
SHARED_DIR = PLUGINS_ROOT / "shared"
TARGETS = ("claude", "codex", "antigravity")

SYNC_MAP = (
    ("post_edit_scan.py", "hooks/post_edit_scan.py"),
    ("pqc-migration-guide.md", "references/pqc-migration-guide.md"),
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sync shared QuantumPatch plugin assets.")
    parser.add_argument("--check", action="store_true", help="Check parity without modifying files.")
    args = parser.parse_args(argv)

    drifted: list[str] = []
    for agent in TARGETS:
        agent_root = PLUGINS_ROOT / agent
        for src_name, dest_rel in SYNC_MAP:
            src = SHARED_DIR / src_name
            dest = agent_root / dest_rel
            src_bytes = src.read_bytes()

            if args.check:
                if not dest.is_file() or dest.read_bytes() != src_bytes:
                    drifted.append(f"{agent}/{dest_rel}")
            else:
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(src_bytes)

        # Keep Apache-2.0 LICENSE synced inside each standalone bundle too.
        lic_src = PLUGINS_ROOT / "LICENSE"
        lic_dest = agent_root / "LICENSE"
        if args.check:
            if not lic_dest.is_file() or lic_dest.read_bytes() != lic_src.read_bytes():
                drifted.append(f"{agent}/LICENSE")
        else:
            lic_dest.write_bytes(lic_src.read_bytes())

    if drifted:
        sys.stderr.write("Shared plugin files out of sync:\n")
        for item in drifted:
            sys.stderr.write(f"  - {item}\n")
        sys.stderr.write("Run: python packages/plugins/scripts/sync_shared.py\n")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

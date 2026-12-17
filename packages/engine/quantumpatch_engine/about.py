# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Who and what produced a report: used in the CBOM and SARIF files people pass on to others."""

from __future__ import annotations

from importlib import metadata

PROJECT_URL = "https://github.com/Abbas-coding/quantumpatch"


def engine_version() -> str:
    """The installed engine version ("0.0.0" when run from a source folder without installing it)."""
    try:
        return metadata.version("quantumpatch-engine")
    except metadata.PackageNotFoundError:
        return "0.0.0"

# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Re-export dependency auditor from `quantumpatch_engine.scanner.dep_audit`."""

from quantumpatch_engine.scanner.dep_audit import CRYPTO_DEP_CATALOG, audit_repo_dependencies

__all__ = ["CRYPTO_DEP_CATALOG", "audit_repo_dependencies"]

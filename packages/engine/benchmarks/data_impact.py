# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Measure the stateful-data classifier: does it block the swaps that would break existing data?

    python benchmarks/data_impact.py

Each `data_impact/<repo>.yaml` pins a repository and labels every shown hash/cipher finding there as
`block` (Tier-2c: stored or external data, never auto-patched) or `safe` (a drop-in swap is fine).
Recall is the share of `block` findings the classifier blocks (stored or external); precision is the
share of blocked findings that should be. Exits 1 when a finding has no label, so labels stay complete.
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

from quantumpatch_engine import classify_data_impact, scan_repo_detailed
from quantumpatch_engine.stateful import CIPHERS, HASHES

sys.path.insert(0, str(Path(__file__).parent))
from run import checkout

HERE = Path(__file__).parent / "data_impact"


def measure(spec: dict) -> tuple[int, int, int, int, list[str]]:
    root = checkout(spec["repo"], spec["url"], spec["commit"])
    labels = {(f["file"], int(f["line"]), f["algorithm"]): f for f in spec["findings"]}
    res = scan_repo_detailed(root, 10**6, 10**6)
    tp = fn = fp = tn = 0
    notes: list[str] = []
    for c in res.all_candidates:
        if c.likely_noise or c.algorithm not in HASHES | CIPHERS | {"Weak-KDF"}:
            continue
        label = labels.get((c.file_path, c.line_start, c.algorithm))
        if label is None:
            notes.append(f"UNLABELLED {c.file_path}:{c.line_start} {c.algorithm}")
            continue
        text = (root / c.file_path).read_text(encoding="utf-8", errors="replace")
        got = classify_data_impact(text, algorithm=c.algorithm, language=c.language, line_start=c.line_start,
                                   line_end=c.line_end, file_path=c.file_path, repo_root=root)
        blocked, should = got.blocks_auto_fix, label["expect"] == "block"
        tp += blocked and should
        fn += should and not blocked
        fp += blocked and not should
        tn += not blocked and not should
        if blocked != should:
            notes.append(f"{'MISSED' if should else 'OVER-BLOCKED'} {c.file_path}:{c.line_start} "
                         f"({label['why']}) -> {got.kind or 'unknown'}: {got.reason}")
    return tp, fn, fp, tn, notes


def main() -> int:
    unlabelled = False
    for path in sorted(HERE.glob("*.yaml")):
        spec = yaml.safe_load(path.read_text())
        tp, fn, fp, tn, notes = measure(spec)
        recall = f"{tp / (tp + fn):.0%}" if tp + fn else "n/a"
        precision = f"{tp / (tp + fp):.0%}" if tp + fp else "n/a"
        print(f"{spec['repo']}: {tp + fn} unsafe swaps, {tp} blocked (recall {recall}); {fp} safe swaps blocked "
              f"(precision {precision}); {tn} safe swaps left alone")
        for n in notes:
            print("  " + n)
        unlabelled |= any(n.startswith("UNLABELLED") for n in notes)
    return 1 if unlabelled else 0


if __name__ == "__main__":
    sys.exit(main())

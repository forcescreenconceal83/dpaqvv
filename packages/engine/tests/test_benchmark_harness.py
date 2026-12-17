# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""The benchmark harness's arithmetic (benchmarks/run.py), on made-up hits: no network needed."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

from quantumpatch_engine import Candidate

_spec = importlib.util.spec_from_file_location("bench_run", Path(__file__).parents[1] / "benchmarks" / "run.py")
bench = importlib.util.module_from_spec(_spec)
sys.modules["bench_run"] = bench  # dataclasses look their module up while the file loads
_spec.loader.exec_module(bench)


def hit(file: str, line: int, algorithm: str = "MD5", **extra) -> Candidate:
    return Candidate(id=f"{file}:{line}", file_path=file, line_start=line, line_end=line, language="python",
                     algorithm=algorithm, category="hash", rule_id="r", detector=extra.pop("detector", "regex"),
                     confidence=0.9, matched_text="x", code_snippet="x", snippet_start_line=line,
                     fix_tier="tier_1_auto", recommended_target="SHA-256", standard_ref="", severity="high",
                     vulnerability_score=5.0, quantum_threat="none", **extra)


def test_precision_recall_and_top15() -> None:
    real_found, real_not_in_top = hit("a.py", 1), hit("a.py", 2)
    noise, real_hidden = hit("a.py", 3, likely_noise=True), hit("a.py", 4, likely_noise=True)
    labels = {
        ("a.py", 1, "MD5"): {"verdict": "real"},
        ("a.py", 2, "MD5"): {"verdict": "real"},
        ("a.py", 3, "MD5"): {"verdict": "noise"},
        ("a.py", 4, "MD5"): {"verdict": "real"},  # a real use the scanner wrongly marks as noise
        ("b.py", 9, "MD5"): {"verdict": "real", "found_by": "review"},  # missed by the scanner
    }
    run = bench.RepoResult(name="demo", commit="0" * 40, files=2, seconds=0.1,
                           hits=[real_found, real_not_in_top, noise, real_hidden], top=[real_found, noise],
                           labels=labels)
    total = bench.summarise([run])["total"]
    assert (total["hits"], total["real"], total["noise"]) == (4, 3, 1)       # precision 3/4
    assert (total["shown"], total["shown_real"]) == (2, 2)                    # precision shown 2/2
    assert (total["real_total"], total["found"], total["found_top"]) == (4, 3, 1)  # recall 3/4, @15 1/4
    assert total["found_shown"] == 2                                         # recall shown 2/4: line 4 is hidden
    assert bench.ratio(2, 3) == "67%" and bench.ratio(0, 0) == "n/a"


def test_unlabelled_hits_are_reported() -> None:
    run = bench.RepoResult(name="demo", commit="0" * 40, files=1, seconds=0.1, hits=[hit("a.py", 5)], top=[],
                           labels={})
    assert run.verdict(run.hits[0]) is None


def test_report_compares_with_and_without_tree_sitter() -> None:
    labels = {("a.py", 1, "MD5"): {"verdict": "real"}, ("a.py", 2, "MD5"): {"verdict": "noise"}}
    both = bench.RepoResult(name="demo", commit="0" * 40, files=1, seconds=0.1, hits=[hit("a.py", 1)],
                            top=[hit("a.py", 1)], labels=labels)
    regex = bench.RepoResult(name="demo", commit="0" * 40, files=1, seconds=0.1, hits=[hit("a.py", 2)],
                             top=[hit("a.py", 2)], labels=labels)
    corpus = [{"name": "demo", "url": "https://example.invalid/demo"}]
    text = bench.report([both], corpus, [regex])
    assert "| Regex only | 1 | 1 | 0% | 1 | 0 | 0% | 0% |" in text
    assert "| With Tree-sitter | 1 | 1 | 100% | 1 | 1 | 100% | 100% |" in text
    assert "With and without Tree-sitter" not in bench.report([both], corpus)


def test_update_results_needs_the_parsers(monkeypatch) -> None:
    monkeypatch.setattr(bench.parsers, "installed", lambda: {"javascript": False})
    try:
        bench.main(["--update-results"])
    except SystemExit as e:
        assert "parsers" in str(e)
    else:
        raise AssertionError("--update-results ran without the parsers")

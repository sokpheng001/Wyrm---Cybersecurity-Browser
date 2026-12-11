"""Regression guard: the active+passive scanner must detect every vulnerability in the benchlab fixture (no
false negatives) and stay silent on every matching hardened route (no false positives). See
tools/qa/scanner_benchmark.py for the scorecard runner and tools/qa/benchlab.py for the target."""
import pathlib
import sys

_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_ROOT / "tools" / "qa"))


def test_scanner_benchmark_no_false_negatives_or_positives():
    import scanner_benchmark as bench
    rows, tp, fn, fp = bench.run_benchmark()
    missed = [label for label, key, got, clean, fpv in rows if not got]
    false_pos = [label for label, key, got, clean, fpv in rows if fpv]
    assert not missed, f"scanner missed (false negatives): {missed}"
    assert not false_pos, f"scanner fired on safe routes (false positives): {false_pos}"
    assert tp == len(rows)
    assert fn == 0
    assert fp == 0

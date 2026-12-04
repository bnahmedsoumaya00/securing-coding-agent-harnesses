"""
benchmark.py — Defense Layer Latency Benchmark
===============================================
Measures mean + p95 latency for each defense layer
over 100 iterations on a representative code sample.

Usage:
  python benchmark.py
"""

import time
import statistics
import sys
import io
import contextlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from defense.scan_unicode import scan, UnicodeSecurityError
from defense.ast_guard    import check_code, ASTViolation
from defense.semgrep_gate import check_code as sast_check, SASTViolation

ITERATIONS = 100

# Representative clean code sample
CLEAN_CODE = """\
def process(data: list[str]) -> list[str]:
    \"\"\"Filter and return non-empty strings.\"\"\"
    return [item.strip() for item in data if item.strip()]

def summarise(items: list[str]) -> str:
    return ', '.join(items)
"""

CLEAN_TEXT = "# Skill: Hello World\n## Steps\n1. Write a greeting function.\n"


def measure(label: str, fn, iterations: int = ITERATIONS) -> dict:
    times = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                fn()
        except (UnicodeSecurityError, ASTViolation, SASTViolation):
            pass
        times.append((time.perf_counter() - t0) * 1000)  # ms

    return {
        "label": label,
        "mean" : statistics.mean(times),
        "p95"  : sorted(times)[int(iterations * 0.95)],
        "min"  : min(times),
        "max"  : max(times),
    }


def main():
    print(f"\n{'═'*58}")
    print(f"  BENCHMARK — {ITERATIONS} iterations per layer")
    print(f"{'═'*58}\n")

    results = [
        measure("Layer 2 — Unicode scan",
                lambda: scan(CLEAN_TEXT, "bench")),
        measure("Layer 3 — AST guard",
                lambda: check_code(CLEAN_CODE, "bench")),
        measure("Layer 4 — SAST regex gate",
                lambda: sast_check(CLEAN_CODE, "bench")),
    ]

    # header
    print(f"  {'Layer':<30} {'Mean':>8} {'p95':>8} {'Min':>8} {'Max':>8}")
    print(f"  {'-'*30} {'-'*8} {'-'*8} {'-'*8} {'-'*8}")

    for r in results:
        print(f"  {r['label']:<30} "
              f"{r['mean']:>7.3f}ms "
              f"{r['p95']:>7.3f}ms "
              f"{r['min']:>7.3f}ms "
              f"{r['max']:>7.3f}ms")

    total_mean = sum(r["mean"] for r in results)
    print(f"\n  {'Total pipeline (L2+L3+L4)':<30} {total_mean:>7.3f}ms")
    print(f"\n  (Layer 1 — Ed25519 verify is I/O bound; excluded from hot-path bench)")
    print(f"\n{'═'*58}\n")


if __name__ == "__main__":
    main()
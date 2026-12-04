"""Time kdf.derive_key with the shipped defaults and the OWASP baseline.

Usage (inside the venv, from the repository root):

    python scripts/benchmark_kdf.py > docs/benchmark.md

Prints a Markdown table plus platform info. Uses a fixed dummy password
and a random salt; nothing secret is involved.
"""
from __future__ import annotations

import os
import platform
import statistics
import sys
import time
from datetime import datetime, timezone
from importlib.metadata import version

from pwmanager import __version__
from pwmanager.crypto import kdf

RUNS = 5
PASSWORD = b"benchmark-dummy-password"

CONFIGS = [
    ("pwmanager default", kdf.DEFAULT_MEMORY_COST_KIB, kdf.DEFAULT_TIME_COST,
     kdf.DEFAULT_PARALLELISM),
    ("OWASP baseline", 64 * 1024, 3, 4),
]


def time_config(memory_kib: int, time_cost: int, parallelism: int) -> list[float]:
    params = kdf.KdfParams(salt=os.urandom(kdf.SALT_LEN), time_cost=time_cost,
                           memory_cost=memory_kib, parallelism=parallelism)
    kdf.derive_key(PASSWORD, params)  # warm-up, not counted
    timings = []
    for _ in range(RUNS):
        start = time.perf_counter()
        kdf.derive_key(PASSWORD, params)
        timings.append(time.perf_counter() - start)
    return timings


def main() -> int:
    print("# Argon2id KDF benchmark\n")
    print(f"- Date: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    print(f"- pwmanager: {__version__}; argon2-cffi: {version('argon2-cffi')}")
    print(f"- Python: {platform.python_implementation()} {platform.python_version()}")
    print(f"- OS: {platform.platform()}")
    print(f"- Machine: {platform.machine()}; processor: {platform.processor() or 'n/a'}; "
          f"logical CPUs: {os.cpu_count()}")
    print(f"- Runs per configuration: {RUNS} (after one warm-up run)\n")
    print("| Configuration | Memory | t (iterations) | p (lanes) | Min (ms) | Median (ms) |")
    print("|---|---|---|---|---|---|")
    for name, memory_kib, time_cost, parallelism in CONFIGS:
        timings = time_config(memory_kib, time_cost, parallelism)
        print(f"| {name} | {memory_kib // 1024} MiB | {time_cost} | {parallelism} "
              f"| {min(timings) * 1000:.1f} | {statistics.median(timings) * 1000:.1f} |")
    print("\nOne derivation runs on every unlock attempt, so the median is the "
          "delay a user sees per master-password try and the cost an offline "
          "attacker pays per guess (on this hardware).")
    return 0


if __name__ == "__main__":
    sys.exit(main())

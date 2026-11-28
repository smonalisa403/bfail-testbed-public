"""Shared timing harness for micro-benchmarks (docs/METHODOLOGY.md, "Common rules").

- Inputs for every iteration (warm-up included) are built BEFORE the timed region.
- Warm-up iterations run first and are not recorded.
- ``gc.disable()`` inside the timed loop, re-enabled in ``finally``.
- Timer: ``time.perf_counter_ns()`` around each single call; raw ns stored per iteration.
- R runs × N iterations; every run times every benchmark in sequence (interleaved), so runs are
  independent in time; one raw CSV per run (long format).
- ``T_timer`` (an empty call) is recorded like any other row, so the timer + call overhead
  is visible. It is never subtracted from other rows.
"""

from __future__ import annotations

import csv
import gc
import os
import socket
import statistics
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import sysinfo

REPO = Path(__file__).resolve().parents[1]
RAW_FIELDS = ["run", "primitive", "param", "iter", "ns"]


def child_env(extra_drop: tuple[str, ...] = ()) -> dict[str, str]:
    """Environment for child processes: ``src/`` on PYTHONPATH, unbuffered output."""
    env = dict(os.environ)
    src = str(REPO / "src")
    env["PYTHONPATH"] = src + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env["PYTHONUNBUFFERED"] = "1"
    for k in extra_drop:
        env.pop(k, None)
    return env


def wait_port(host: str, port: int, timeout_s: float = 10.0) -> None:
    """Poll a TCP connect until the RSU accepts connections."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return
        except OSError:
            if time.monotonic() > deadline:
                raise TimeoutError(f"{host}:{port} not reachable within {timeout_s} s") from None
            time.sleep(0.01)


def somaxconn() -> int | None:
    """OS cap on a listen() backlog (macOS kern.ipc.somaxconn, Linux net.core.somaxconn)."""
    try:
        p = Path("/proc/sys/net/core/somaxconn")
        if p.exists():
            return int(p.read_text().strip())
        r = subprocess.run(
            ["sysctl", "-n", "kern.ipc.somaxconn"], capture_output=True, text=True, timeout=5
        )
        return int(r.stdout.strip()) if r.returncode == 0 else None
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def cores() -> int:
    return os.cpu_count() or 1


def results_root() -> Path:
    """``results/raw`` — or ``$BFAIL_RESULTS_ROOT`` (rehearsals that must not touch results/)."""
    env = os.environ.get("BFAIL_RESULTS_ROOT")
    return Path(env) if env else REPO / "results" / "raw"


def out_dir(experiment: str, override: str | Path | None = None) -> Path:
    """``results/raw/<hostname>/<experiment>/<UTC-timestamp>/`` (created)."""
    if override:
        out = Path(override)
    else:
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out = results_root() / socket.gethostname() / experiment / ts
    out.mkdir(parents=True, exist_ok=True)
    return out


@dataclass
class Bench:
    """One timed operation: ``fn(make_input())``; ``param`` labels e.g. the input size."""

    name: str
    fn: Callable[[Any], Any]
    make_input: Callable[[], Any]
    param: str = ""


def _noop(_x: Any) -> None:
    return None


def timer_bench() -> Bench:
    return Bench("T_timer", _noop, lambda: None, "empty call")


def time_block(bench: Bench, n: int, warmup: int) -> list[int]:
    """Return n raw ns timings of ``bench.fn``; inputs prepared before timing."""
    if n < 1 or warmup < 0:
        raise ValueError("need n >= 1 and warmup >= 0")
    inputs = [bench.make_input() for _ in range(warmup + n)]
    fn = bench.fn
    pc = time.perf_counter_ns
    for x in inputs[:warmup]:
        fn(x)
    timed = inputs[warmup:]
    out = [0] * n
    sink: list[Any] = [None] * n  # keeps results alive: no deallocation inside the timed region
    gc.collect()
    gc.disable()
    try:
        for i in range(n):
            x = timed[i]
            t0 = pc()
            r = fn(x)
            t1 = pc()
            out[i] = t1 - t0
            sink[i] = r
    finally:
        gc.enable()
    del sink
    return out


def run_all(
    benches: Sequence[Bench],
    runs: int,
    n: int,
    warmup: int,
    out: Path,
    meta: sysinfo.Meta,
    progress: bool = True,
    before_run: Callable[[int], None] | None = None,
) -> dict[tuple[str, str], list[int]]:
    """R runs × every bench; writes ``run{r}.csv``; returns all timings per (name, param).

    ``before_run(r)`` (untimed, outside the snapshot window) can prepare fresh shared inputs.
    """
    allt: dict[tuple[str, str], list[int]] = {}
    for r in range(1, runs + 1):
        if before_run is not None:
            before_run(r)
        before = sysinfo.snapshot()
        t_run = time.monotonic()
        path = out / f"run{r}.csv"
        with path.open("w", newline="") as f:
            w = csv.writer(f)
            w.writerow(RAW_FIELDS)
            for b in benches:
                ts = time_block(b, n, warmup)
                w.writerows((r, b.name, b.param, i, t) for i, t in enumerate(ts))
                allt.setdefault((b.name, b.param), []).extend(ts)
                if progress:
                    print(
                        f"  run {r}/{runs} {b.name:18s} {b.param:12s} "
                        f"median {statistics.median(ts) / 1e3:10.3f} µs",
                        flush=True,
                    )
        after = sysinfo.snapshot()
        meta.add_run(r, before, after, file=path.name, seconds=round(time.monotonic() - t_run, 3))
    return allt


def print_medians(allt: dict[tuple[str, str], list[int]], unit: str = "µs") -> None:
    """Console summary (orientation only — paper numbers come from analysis/)."""
    scale = {"ns": 1.0, "µs": 1e3, "ms": 1e6}[unit]
    print(f"\nConsole summary (orientation only — paper numbers come from analysis/), {unit}:")
    print(f"{'primitive':20s} {'param':14s} {'n':>6s} {'median':>12s}")
    for (name, param), ts in allt.items():
        print(f"{name:20s} {param:14s} {len(ts):6d} {statistics.median(ts) / scale:12.3f}")

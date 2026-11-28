"""E4b — registered vehicles: credential-store size vs lookup and RSU latency.

Method: docs/METHODOLOGY.md, E4(b).

For every backend in ``store_scale.backends`` (dict, sqlite) and size in ``store_scale.sizes``
(10^3 … 10^6 entries), one FRESH subprocess (clean memory figures) builds a store and times, with
the bench harness (warm-up, gc disabled, ``bench.runs`` × ``bench.iterations``, raw ns):
  T_lookup_real   store.get(ID_V) of the real registered vehicle
  T_lookup_rand   store.get(ID) of a random filler (so sqlite's page cache is not always hot)
  T_rsu_steps234  protocol.rsu_step2 → rsu_step3 → rsu_step4 on a fresh MSG1 of the real vehicle
                  (MSG1s precomputed before the timed region; ``now`` = T1 and T2 = T1 are passed
                  in, so no clock is read inside the timing and the freshness check passes)
  T_timer         empty call (timer + call overhead, never subtracted)
Per cell (cell.json and the cell's meta.json): t_gen (filler generation, NOT part of the store),
t_build (DictStore.preload / SqliteStore.preload incl. commits), dict memory as the growth of the
process's peak RSS (ru_maxrss) over generation + build, sqlite file size.

FILLERS ARE SYNTHETIC (DECISIONS.md D12): random 20-byte ID, valid random PU_V = k·G, σ_V EMPTY
(no RA signature; ``verify_record_sig`` is off, as in the paper's operation count). The measured
vehicle is a real registered one (vehicle 0 from state/) with its real ⟨ID_V, PU_V, σ_V⟩.
TESTBED: the local credential store replaces the Hyperledger Fabric lookup.

Outputs: results/raw/<host>/store_scale/<UTC>/<backend>_<size>/run<r>.csv, cell.json, meta.json;
top level: meta.json and scale_summary.csv. sqlite files live in state/scale_tmp/ and are deleted.

Usage:
  python bench/store_scale.py [--sizes 1000 10000] [--backends dict sqlite] [--runs R] [-n N]
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import resource
import secrets
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import _harness  # noqa: E402
import sysinfo  # noqa: E402
from _harness import Bench  # noqa: E402

from bfail import ec, params, protocol  # noqa: E402
from bfail.config import DEFAULT_STATE_DIR, load_config  # noqa: E402
from bfail.entities import VehicleRecord  # noqa: E402
from bfail.store import DictStore, SqliteStore, open_store  # noqa: E402
from net.records import write_csv  # noqa: E402
from net.state import load_rsu, load_vehicle  # noqa: E402

TESTBED_NOTES = [
    "TESTBED: local credential store replaces the Hyperledger Fabric lookup.",
    "SYNTHETIC FILLERS (D12): all entries except one are synthetic: random 20-byte ID, valid "
    "random PU_V = k·G, EMPTY sigma_V (no RA signature; verify_record_sig off).",
    "The measured vehicle is a real registered vehicle (state/, vehicle 0) with its real record.",
    "T_rsu_steps234: MSG1s precomputed before timing; now = T1 and T2 = T1 passed in (pure "
    "protocol functions; no clock in the timed region).",
    "Memory (dict) = growth of peak RSS (ru_maxrss) over filler generation + build, normalised "
    "to bytes; includes Python object overhead of the records and the store dict.",
]

CHUNK = 10_000
RAND_SAMPLE = 10_000


def maxrss_bytes() -> int:
    """Peak RSS of this process in bytes (macOS reports bytes, Linux KiB)."""
    r = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(r) if platform.system() == "Darwin" else int(r) * 1024


def make_fillers(count: int, taken: set[bytes]) -> list[VehicleRecord]:
    """SYNTHETIC fillers: random ID (not in ``taken``), PU_V = k·G for random k, σ_V = b""."""
    out: list[VehicleRecord] = []
    while len(out) < count:
        id_v = secrets.token_bytes(params.ID_LEN)
        if id_v in taken:
            continue
        taken.add(id_v)
        k = secrets.randbelow(params.q - 1) + 1
        out.append(VehicleRecord(id_v=id_v, pu_v=ec.mul_fixed(k), sigma_v=b""))
    return out


def build_store(
    backend: str, size: int, real: VehicleRecord, sqlite_path: Path
) -> tuple[DictStore | SqliteStore, list[bytes], dict[str, Any]]:
    """Store with ``size`` entries: size−1 synthetic fillers + the real record."""
    taken = {real.id_v}
    sample: list[bytes] = []
    t_gen = t_build = 0
    rss0 = maxrss_bytes()
    pc = time.perf_counter_ns
    if backend == "dict":
        t0 = pc()
        recs = make_fillers(size - 1, taken)
        t_gen = pc() - t0
        sample = [r.id_v for r in recs[:RAND_SAMPLE]]
        rss_gen = maxrss_bytes()
        store: DictStore | SqliteStore = DictStore()
        t0 = pc()
        store.preload(recs + [real])
        t_build = pc() - t0
        del recs
    elif backend == "sqlite":
        sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        sqlite_path.unlink(missing_ok=True)
        builder = SqliteStore(sqlite_path)
        left = size - 1
        while left > 0:
            t0 = pc()
            recs = make_fillers(min(CHUNK, left), taken)
            t_gen += pc() - t0
            if len(sample) < RAND_SAMPLE:
                sample += [r.id_v for r in recs[: RAND_SAMPLE - len(sample)]]
            t0 = pc()
            builder.preload(recs)  # one transaction per chunk
            t_build += pc() - t0
            left -= len(recs)
        t0 = pc()
        builder.preload([real])
        t_build += pc() - t0
        builder.close()
        rss_gen = maxrss_bytes()
        store = open_store("sqlite", sqlite_path)  # fresh connection, as an RSU opens it
    else:
        raise ValueError(f"unknown backend {backend!r}")
    rss1 = maxrss_bytes()
    info: dict[str, Any] = {
        "backend": backend,
        "size": size,
        "entries": len(store),
        "synthetic_fillers": size - 1,
        "real_records": 1,
        "t_gen_ns": t_gen,
        "t_build_ns": t_build,
        "maxrss_before_bytes": rss0,
        "maxrss_after_gen_bytes": rss_gen,
        "maxrss_after_build_bytes": rss1,
        "rand_lookup_sample": len(sample),
    }
    if backend == "dict":
        info["memory_bytes"] = rss1 - rss0
        info["memory_definition"] = "peak-RSS growth over filler generation + DictStore build"
    else:
        info["file_bytes"] = sqlite_path.stat().st_size
    return store, sample, info


def cmd_one(args: argparse.Namespace) -> None:
    """One (backend, size) cell in this process."""
    cfg = load_config(args.config)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    rsu = load_rsu(args.state, "A")
    id_v, pin, obu = load_vehicle(args.state, 0)
    sess = protocol.obu_login(obu, id_v, pin)
    real_store = open_store("sqlite", Path(args.state) / "store.sqlite")
    real = real_store.get(sess.id_v)
    real_store.close()
    if real is None:
        raise SystemExit("vehicle 0 not in state/store.sqlite (run python -m net.ra_setup)")
    sqlite_path = (
        Path(args.state) / "scale_tmp" / f"{args.backend}_{args.size}_{os.getpid()}.sqlite"
    )
    store, sample, info = build_store(args.backend, args.size, real, sqlite_path)
    try:
        delta_t = cfg.delta_t

        def mk_msg1() -> tuple[Any, int]:
            r_j = secrets.randbelow(params.q - 1) + 1
            msg1, _ = protocol.vehicle_step1(sess, rsu.pu_r, r_j, int(time.time()))
            return msg1, secrets.randbelow(params.q - 1) + 1

        def steps234(x: tuple[Any, int]) -> bytes:
            msg1, s_i = x
            st = protocol.rsu_step2(rsu, msg1, msg1.t1, delta_t, store)  # type: ignore[arg-type]
            st = protocol.rsu_step3(rsu, msg1, st)
            _msg2, sk = protocol.rsu_step4(rsu, st, s_i, msg1.t1)
            return sk

        label = f"{args.backend}:{args.size}"
        benches = [
            _harness.timer_bench(),
            Bench("T_lookup_real", store.get, lambda: real.id_v, label),
            Bench("T_lookup_rand", store.get, lambda: secrets.choice(sample), label),
            Bench("T_rsu_steps234", steps234, mk_msg1, label),
        ]
        # sanity (untimed): the real vehicle and a filler are found
        assert store.get(real.id_v) is not None and store.get(sample[0]) is not None
        meta = sysinfo.Meta(
            "E4b store_scale cell",
            cfg,
            {**info, "runs": args.runs, "iterations": args.n, "warmup": args.warmup,
             "rsu": "RSU-A state", "measured_vehicle": "state vehicle 0 (real, registered)",
             "sqlite_page_size": _pragma(store, "page_size"),
             "sqlite_cache_size": _pragma(store, "cache_size")},
            TESTBED_NOTES,
            out,
        )  # fmt: skip
        allt = _harness.run_all(benches, args.runs, args.n, args.warmup, out, meta, progress=False)
        info["median_ns"] = {name: statistics.median(ts) for (name, _p), ts in allt.items()}
        meta.finish(cell=info)
        (out / "cell.json").write_text(json.dumps(info, indent=1))
    finally:
        store.close()
        sqlite_path.unlink(missing_ok=True)


def _pragma(store: Any, name: str) -> Any:
    conn = getattr(store, "_conn", None)
    return None if conn is None else conn.execute(f"PRAGMA {name}").fetchone()[0]


def cmd_all(args: argparse.Namespace) -> None:
    cfg = load_config(args.config)
    sizes = args.sizes or cfg.store_scale_sizes
    backends = args.backends or cfg.store_scale_backends
    out = _harness.out_dir("store_scale", args.out)
    meta = sysinfo.Meta(
        "E4b store_scale",
        cfg,
        {"sizes": sizes, "backends": backends, "runs": args.runs, "iterations": args.n,
         "warmup": args.warmup, "cell_process": "one fresh subprocess per (backend, size)",
         "fillers": "SYNTHETIC (random ID, valid random PU_V, empty sigma_V)"},
        TESTBED_NOTES,
        out,
    )  # fmt: skip
    rows: list[dict[str, Any]] = []
    run = 0
    for backend in backends:
        for size in sizes:
            run += 1
            cell = out / f"{backend}_{size}"
            cmd = [sys.executable, str(Path(__file__).resolve()), "one", "--backend", backend,
                   "--size", str(size), "--out", str(cell), "--runs", str(args.runs),
                   "-n", str(args.n), "--warmup", str(args.warmup),
                   "--state", str(args.state)]  # fmt: skip
            if args.config:
                cmd += ["--config", str(args.config)]
            before = sysinfo.snapshot()
            t0 = time.monotonic()
            subprocess.run(cmd, check=True, env=_harness.child_env())
            meta.add_run(run, before, sysinfo.snapshot(), file=cell.name,
                         seconds=round(time.monotonic() - t0, 3))  # fmt: skip
            info = json.loads((cell / "cell.json").read_text())
            med = info.pop("median_ns")
            row = {k: info.get(k, "") for k in (
                "backend", "size", "entries", "synthetic_fillers", "t_gen_ns", "t_build_ns",
                "memory_bytes", "file_bytes")}  # fmt: skip
            row.update({f"median_{k}_ns": v for k, v in med.items()})
            rows.append(row)
            print(
                f"{backend:6s} {size:>8d}: build {info['t_build_ns'] / 1e9:7.2f} s  "
                f"lookup real {med['T_lookup_real'] / 1e3:7.2f} µs  "
                f"rand {med['T_lookup_rand'] / 1e3:7.2f} µs  "
                f"steps2-4 {med['T_rsu_steps234'] / 1e3:8.1f} µs  "
                + (f"mem {info['memory_bytes'] / 2**20:8.1f} MiB" if backend == "dict"
                   else f"file {info['file_bytes'] / 2**20:8.1f} MiB"),
                flush=True,
            )  # fmt: skip
    write_csv(out / "scale_summary.csv", rows)
    meta.finish(cells=len(rows))
    print("(console medians: orientation only — paper numbers come from analysis/)")
    print(f"wrote {out}")
    for n in TESTBED_NOTES:
        print(n)


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("mode", nargs="?", default="all", choices=["all", "one"])
    ap.add_argument("--config", default=None, help="default: config/testbed.yaml")
    ap.add_argument("--state", default=str(DEFAULT_STATE_DIR))
    ap.add_argument("--sizes", type=int, nargs="+", default=None, help="default: store_scale.sizes")
    ap.add_argument("--backends", nargs="+", default=None, choices=["dict", "sqlite"])
    ap.add_argument("--backend", default=None, choices=["dict", "sqlite"], help="one: backend")
    ap.add_argument("--size", type=int, default=None, help="one: store size")
    ap.add_argument("--runs", type=int, default=None, help="default: bench.runs")
    ap.add_argument("-n", type=int, default=None, help="default: bench.iterations")
    ap.add_argument("--warmup", type=int, default=None, help="default: bench.warmup")
    ap.add_argument("--out", default=None, help="output folder (default results/raw/...)")
    args = ap.parse_args(argv)
    bc = load_config(args.config).data.get("bench", {})
    args.runs = args.runs if args.runs is not None else int(bc.get("runs", 5))
    args.n = args.n if args.n is not None else int(bc.get("iterations", 1000))
    args.warmup = args.warmup if args.warmup is not None else int(bc.get("warmup", 100))
    if args.mode == "one":
        if args.backend is None or args.size is None or args.out is None:
            ap.error("one needs --backend, --size and --out")
        if args.size < 2:
            ap.error("--size must be >= 2 (one real record + fillers)")
        cmd_one(args)
    else:
        cmd_all(args)


if __name__ == "__main__":
    main()

"""Cross-check: is the k·G vs k·P gap real, an artifact, or library behaviour?

Same timing method as E1 (bench/_harness.py): fresh random inputs built BEFORE timing, warm-up
iterations not recorded, gc disabled in the timed loop, one call per iteration, perf_counter_ns,
results kept alive. Rows (P-256 throughout):

pycryptodome, the exact E1 calls
  E1_Tecm_fixed        ec.mul_fixed(k)                 fresh k              (generator table, D8)
  E1_Tecm_var          ec.mul_var(k, P)                fresh k, fresh P
controls (pycryptodome)
  kG_no_table          ec.G * k                        G's coordinates, object WITHOUT the table
  mul_var_on_lib_G     ec.mul_var(k, library G object) the variable-base function on the table G
  kP_reused_P          ec.mul_var(k, P0)               ONE P for every iteration (cache test)
  kP_wire_P            ec.mul_var(k, decode(P))        P decoded from SEC1 (affine, as the RSU sees)
independent implementation (OpenSSL via pyca/cryptography; call overhead included)
  ossl_kG              derive_private_key(k)           OpenSSL k·G (computes the public key)
  ossl_kP              key_k.exchange(ECDH, P)         OpenSSL k·P (ECDH, fresh k and P)
  ossl_kG_as_P         key_k.exchange(ECDH, G)         G handed over as an ordinary point

Output: <out>/raw.csv (run, row, iter, ns) and <out>/meta.json (host, CPU clock, libraries);
summary (median per row, ratios) on stdout. Default <out>: docs/audit/raw/<hostname>_<UTC>/.
Never writes to results/. On a Raspberry Pi it refuses to run unless the CPU clock is pinned
(scaling_min_freq == scaling_max_freq), as for the reported runs (D19).

Usage:  python tools/audit/ecm_crosscheck.py [-n 1000] [--runs 5] [--warmup 100] [--out DIR]
"""

from __future__ import annotations

import argparse
import csv
import gc
import json
import platform
import secrets
import socket
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

import Crypto  # noqa: E402
import cryptography  # noqa: E402
from cryptography.hazmat.backends.openssl import backend as ossl  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec as cec  # noqa: E402

from bfail import ec, params  # noqa: E402
from bfail.encoding import point_to_wire  # noqa: E402

CURVE = cec.SECP256R1()
CPUFREQ = Path("/sys/devices/system/cpu/cpu0/cpufreq")


def k_rand() -> int:
    return secrets.randbelow(params.q - 1) + 1


def p_rand() -> Any:
    return ec.mul_fixed(k_rand())


def ossl_pub(pt: Any) -> Any:
    return cec.EllipticCurvePublicNumbers(int(pt.x), int(pt.y), CURVE).public_key()


def rows() -> list[tuple[str, Callable[[Any], Any], Callable[[], Any]]]:
    from Crypto.PublicKey._point import _curves

    lib_g = _curves["P-256"].G
    p0 = p_rand()
    g_pub = ossl_pub(ec.G)
    return [
        ("E1_Tecm_fixed", ec.mul_fixed, k_rand),
        ("E1_Tecm_var", lambda x: ec.mul_var(x[0], x[1]), lambda: (k_rand(), p_rand())),
        ("kG_no_table", lambda k: ec.G * k, k_rand),
        ("mul_var_on_lib_G", lambda k: ec.mul_var(k, lib_g), k_rand),
        ("kP_reused_P", lambda k: ec.mul_var(k, p0), k_rand),
        ("kP_wire_P", lambda x: ec.mul_var(x[0], x[1]),
         lambda: (k_rand(), ec.decode_point(point_to_wire(p_rand())))),
        ("ossl_kG", lambda k: cec.derive_private_key(k, CURVE), k_rand),
        ("ossl_kP", lambda x: x[0].exchange(cec.ECDH(), x[1]),
         lambda: (cec.derive_private_key(k_rand(), CURVE), ossl_pub(p_rand()))),
        ("ossl_kG_as_P", lambda key: key.exchange(cec.ECDH(), g_pub),
         lambda: cec.derive_private_key(k_rand(), CURVE)),
    ]  # fmt: skip


def time_block(fn: Callable[[Any], Any], mk: Callable[[], Any], n: int, warmup: int) -> list[int]:
    inputs = [mk() for _ in range(warmup + n)]
    for x in inputs[:warmup]:
        fn(x)
    out, sink = [0] * n, [None] * n
    pc = time.perf_counter_ns
    gc.collect()
    gc.disable()
    try:
        for i, x in enumerate(inputs[warmup:]):
            t0 = pc()
            r = fn(x)
            out[i] = pc() - t0
            sink[i] = r
    finally:
        gc.enable()
    return out


def _read(p: Path) -> str | None:
    try:
        return p.read_text().strip()
    except OSError:
        return None


def _vcgencmd(*args: str) -> str | None:
    try:
        return subprocess.run(["vcgencmd", *args], capture_output=True, text=True,
                              timeout=5).stdout.strip()  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return None


def host_info() -> dict[str, Any]:
    board = _read(Path("/proc/device-tree/model")) or platform.machine()
    return {
        "hostname": socket.gethostname(),
        "board": board.replace("\x00", ""),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "pycryptodome": Crypto.__version__,
        "cryptography": cryptography.__version__,
        "cryptography_openssl": ossl.openssl_version_text(),
        "scaling_governor": _read(CPUFREQ / "scaling_governor"),
        "scaling_min_freq_khz": _read(CPUFREQ / "scaling_min_freq"),
        "scaling_max_freq_khz": _read(CPUFREQ / "scaling_max_freq"),
        "fixed_base_impl": ec.FIXED_BASE_IMPL,
    }


def pi_snapshot() -> dict[str, Any]:
    return {"utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "temp": _vcgencmd("measure_temp"), "arm_clock": _vcgencmd("measure_clock", "arm"),
            "throttled": _vcgencmd("get_throttled"),
            "cur_freq_khz": _read(CPUFREQ / "scaling_cur_freq")}  # fmt: skip


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("-n", type=int, default=1000)
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--warmup", type=int, default=100)
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)
    info = host_info()
    is_pi = "Raspberry Pi" in info["board"]
    if is_pi and (info["scaling_min_freq_khz"] is None
                  or info["scaling_min_freq_khz"] != info["scaling_max_freq_khz"]):  # fmt: skip
        print(f"REFUSED: Pi clock not pinned (min {info['scaling_min_freq_khz']}, max "
              f"{info['scaling_max_freq_khz']} kHz); pin it as for the reported runs.")
        return 2
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = Path(args.out) if args.out else REPO / "docs/audit/raw" / f"{info['hostname']}_{stamp}"
    out.mkdir(parents=True, exist_ok=True)
    meta: dict[str, Any] = {"tool": "tools/audit/ecm_crosscheck.py", "host": info,
                            "params": vars(args), "snapshots": []}  # fmt: skip
    if is_pi:
        meta["snapshots"].append(pi_snapshot())
    data: dict[str, list[int]] = {}
    with (out / "raw.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["run", "row", "iter", "ns"])
        for r in range(1, args.runs + 1):
            for name, fn, mk in rows():
                ts = time_block(fn, mk, args.n, args.warmup)
                w.writerows((r, name, i, t) for i, t in enumerate(ts))
                data.setdefault(name, []).extend(ts)
            print(f"run {r}/{args.runs} done", flush=True)
    if is_pi:
        meta["snapshots"].append(pi_snapshot())
    med = {k: statistics.median(v) for k, v in data.items()}
    meta["median_ns"] = med
    meta["ratios"] = {
        "pycryptodome E1 kP / kG": med["E1_Tecm_var"] / med["E1_Tecm_fixed"],
        "pycryptodome kG without table / kG with table": med["kG_no_table"] / med["E1_Tecm_fixed"],
        "OpenSSL kP / kG": med["ossl_kP"] / med["ossl_kG"],
        "OpenSSL G-as-point / kG": med["ossl_kG_as_P"] / med["ossl_kG"],
    }
    (out / "meta.json").write_text(json.dumps(meta, indent=1))
    print(f"\nhost {info['hostname']} ({info['board']}), governor {info['scaling_governor']}, "
          f"min/max {info['scaling_min_freq_khz']}/{info['scaling_max_freq_khz']} kHz")  # fmt: skip
    print(f"pycryptodome {info['pycryptodome']}, cryptography {info['cryptography']} "
          f"({info['cryptography_openssl']})")  # fmt: skip
    print(f"{'row':20s} {'n':>6s} {'median µs':>12s}")
    for k, v in med.items():
        print(f"{k:20s} {len(data[k]):6d} {v / 1e3:12.2f}")
    for k, v in meta["ratios"].items():
        print(f"ratio {k}: {v:.2f}")
    if is_pi:
        print("Pi snapshots:", meta["snapshots"])
    print(f"wrote {out}/raw.csv, meta.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

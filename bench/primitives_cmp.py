"""E1b — comparison primitives that E1 (Option A) does not measure (docs/METHODOLOGY.md, Option B).

Same method as E1 (bench/primitives.py, bench/_harness.py): one timed call per iteration,
``time.perf_counter_ns``, fresh random inputs built BEFORE the timed region, 100 un-recorded
warm-up iterations, ``gc.disable()`` inside the timed loop, R runs × N iterations (bench.runs ×
bench.iterations), raw ns per iteration in ``run<r>.csv``, ``meta.json`` from bench/sysinfo.py
(library versions, Pi temperature / clock / throttling before and after every run).

These rows exist so that the cost of other schemes' operations can be priced with measured
values on the same two hosts (analysis/reprice.py). They are NOT used by B-FAIL.

  Tbp         pairing e(P, Q), P in G1, Q in G2, BLS12-381     py_arkworks_bls12381 GT.pairing
  Tmtp        map-to-point (hash to G1), 32 B msg, RFC 9380    G1Point.hash_to_curve (SSWU_RO)
  Tsm_bls_g1  scalar multiplication k·P in G1 (BLS12-381)      G1Point * Scalar
  Tpa_bls_g1  point addition P + Q in G1 (BLS12-381)           G1Point + G1Point
  Tsenc       AES-128-GCM encrypt + tag, 128 B plaintext       pycryptodome AES.MODE_GCM
  Tsdec       AES-128-GCM decrypt + verify, 128 B ciphertext   pycryptodome AES.MODE_GCM
  Tmi         modular inverse a^-1 mod q, 256-bit (P-256 q)    gmpy2.invert
  T_timer     empty call (timer + call overhead, never subtracted)

NOT implemented (DECISIONS.md D7: "Ask before implementing Tex or Tpk(enc)"): Tex (its definition
depends on the cited scheme) and Tpk(enc) (ECIES-P256 or RSA-OAEP, scheme-dependent).

D19: on the Raspberry Pi the run is REFUSED unless the CPU clock is pinned
(scaling_min_freq == scaling_max_freq, both recorded in meta.json), so these rows are taken at the
same operating point as the reported E1 run.

Output: results/raw/<host>/primitives_cmp/<UTC>/run<r>.csv (run, primitive, param, iter, ns)
        + meta.json.

Usage:  python bench/primitives_cmp.py [--warmup 100] [-n 1000] [--runs 5] [--out DIR]
"""

from __future__ import annotations

import argparse
import secrets
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import _harness  # noqa: E402
import gmpy2  # noqa: E402
import sysinfo  # noqa: E402
from _harness import Bench  # noqa: E402
from Crypto.Cipher import AES  # noqa: E402

from bfail import params  # noqa: E402
from bfail.config import Config, load_config  # noqa: E402

TESTBED_NOTES = [
    "E1b: comparison primitives used by other schemes, NOT by B-FAIL; same harness as E1.",
    "Tex and Tpk(enc) are not implemented (DECISIONS.md D7: definition needed per cited scheme).",
    "T_timer = empty call through the same harness; reported, never subtracted.",
]

MSG_LEN = 32  # map-to-point message (bytes)
SYM_LEN = (
    128  # AES-GCM plaintext (bytes), docs/METHODOLOGY.md (E1b, AES-128-GCM)
)
DST = b"BFAIL-TESTBED-E1B-H2C-V01-"  # RFC 9380 domain separation tag (any fixed tag)

Q = gmpy2.mpz(params.q)


def _bls() -> Any:
    try:
        import py_arkworks_bls12381 as bls
    except ImportError as exc:  # the Pi's requirements-pi.txt does not list it (Option A only)
        raise SystemExit(
            "py_arkworks_bls12381 is not installed on this host; E1b needs it for Tbp / Tmtp / "
            "Tsm_bls_g1 / Tpa_bls_g1 (pip install py_arkworks_bls12381==0.5.0, the RSU host's "
            f"version). ({exc})"
        ) from None
    return bls


def require_pinned_clock(host: dict[str, Any]) -> str:
    """D19: refuse on a Raspberry Pi whose CPU frequency is not pinned; return a description."""
    lo, hi = host.get("cpu_freq_min_khz"), host.get("cpu_freq_max_khz")
    is_pi = "Raspberry Pi" in str(host.get("board_model", ""))
    if is_pi and (lo in (None, "", "n/a") or str(lo) != str(hi)):
        raise SystemExit(
            f"D19: Pi CPU clock is not pinned (scaling_min_freq={lo}, scaling_max_freq={hi} kHz). "
            "Pin it exactly as for the reported E1 run before measuring."
        )
    if is_pi:
        return f"pinned at {int(str(lo)) // 1000} MHz (scaling_min_freq = scaling_max_freq, D19)"
    return f"not pinned by the harness (host reports min={lo}, max={hi})"


def rand_scalar_q() -> int:
    return secrets.randbelow(params.q - 1) + 1


def comparison_benches(bls: Any) -> list[Bench]:
    def bls_scalar() -> Any:
        # uniform in [0, r) via the library's reduction of 64 random bytes
        return bls.Scalar.from_le_bytes_mod_order(secrets.token_bytes(64))

    def g1() -> Any:
        return bls.G1Point() * bls_scalar()

    def g2() -> Any:
        return bls.G2Point() * bls_scalar()

    def gcm_enc_input() -> tuple[bytes, bytes, bytes]:
        return secrets.token_bytes(16), secrets.token_bytes(12), secrets.token_bytes(SYM_LEN)

    def gcm_enc(x: tuple[bytes, bytes, bytes]) -> tuple[bytes, bytes]:
        return AES.new(x[0], AES.MODE_GCM, nonce=x[1]).encrypt_and_digest(x[2])

    def gcm_dec_input() -> tuple[bytes, bytes, bytes, bytes]:
        k, nonce, pt = gcm_enc_input()
        ct, tag = gcm_enc((k, nonce, pt))
        return k, nonce, ct, tag

    def gcm_dec(x: tuple[bytes, bytes, bytes, bytes]) -> bytes:
        return AES.new(x[0], AES.MODE_GCM, nonce=x[1]).decrypt_and_verify(x[2], x[3])

    return [
        _harness.timer_bench(),
        Bench("Tbp", lambda x: bls.GT.pairing(x[0], x[1]), lambda: (g1(), g2()), "BLS12-381"),
        Bench(
            "Tmtp",
            lambda m: bls.G1Point.hash_to_curve(DST, m),
            lambda: secrets.token_bytes(MSG_LEN),
            f"BLS12-381 G1, SSWU_RO, {MSG_LEN}B",
        ),
        Bench("Tsm_bls_g1", lambda x: x[0] * x[1], lambda: (g1(), bls_scalar()), "BLS12-381 G1"),
        Bench("Tpa_bls_g1", lambda x: x[0] + x[1], lambda: (g1(), g1()), "BLS12-381 G1"),
        Bench("Tsenc", gcm_enc, gcm_enc_input, f"AES-128-GCM {SYM_LEN}B"),
        Bench("Tsdec", gcm_dec, gcm_dec_input, f"AES-128-GCM {SYM_LEN}B"),
        Bench(
            "Tmi",
            lambda a: gmpy2.invert(a, Q),
            lambda: gmpy2.mpz(rand_scalar_q()),
            "gmpy2 256-bit mod q",
        ),
    ]


def self_check(bls: Any) -> None:
    """Untimed correctness checks of the benchmarked calls (bilinearity, AES-GCM round trip)."""
    a, b = 0x1234567, 0x89ABCDEF
    sa, sb, sab = bls.Scalar(a), bls.Scalar(b), bls.Scalar(a * b)
    if bls.GT.pairing(bls.G1Point() * sa, bls.G2Point() * sb) != bls.GT.pairing(
        bls.G1Point(), bls.G2Point() * sab
    ):
        raise SystemExit("self-check failed: pairing is not bilinear")
    if not bls.G1Point.hash_to_curve(DST, b"abc").is_in_subgroup():
        raise SystemExit("self-check failed: hash_to_curve output not in G1")
    k, n, m = secrets.token_bytes(16), secrets.token_bytes(12), secrets.token_bytes(SYM_LEN)
    ct, tag = AES.new(k, AES.MODE_GCM, nonce=n).encrypt_and_digest(m)
    if AES.new(k, AES.MODE_GCM, nonce=n).decrypt_and_verify(ct, tag) != m:
        raise SystemExit("self-check failed: AES-GCM round trip")
    x = gmpy2.mpz(rand_scalar_q())
    if (x * gmpy2.invert(x, Q)) % Q != 1:
        raise SystemExit("self-check failed: modular inverse")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--config", default=None, help="default: config/testbed.yaml")
    ap.add_argument("--warmup", type=int, default=None, help="default: bench.warmup")
    ap.add_argument("-n", type=int, default=None, help="iterations per run (bench.iterations)")
    ap.add_argument("--runs", type=int, default=None, help="default: bench.runs")
    ap.add_argument("--out", default=None, help="output folder (default results/raw/...)")
    ap.add_argument("--state", default=None, help="ignored (run_all passes it to every script)")
    ap.add_argument("-q", "--quiet", action="store_true", help="no per-bench progress lines")
    args = ap.parse_args(argv)

    cfg: Config = load_config(args.config)
    bc = cfg.data.get("bench", {})
    warmup = args.warmup if args.warmup is not None else int(bc.get("warmup", 100))
    n = args.n if args.n is not None else int(bc.get("iterations", 1000))
    runs = args.runs if args.runs is not None else int(bc.get("runs", 5))
    bls = _bls()
    # checked before any folder is created (collect_static is what Meta records)
    clock_desc = require_pinned_clock(sysinfo.collect_static(cfg))
    self_check(bls)

    out = _harness.out_dir("primitives_cmp", args.out)
    meta = sysinfo.Meta(
        "E1b comparison primitives (Option B subset)",
        cfg,
        {
            "warmup": warmup,
            "iterations_per_run": n,
            "runs": runs,
            "cpu_clock": clock_desc,
            "rng": "secrets (CSPRNG) for all inputs",
            "Tbp_impl": "py_arkworks_bls12381 GT.pairing(G1, G2), BLS12-381, random points",
            "Tmtp_impl": f"py_arkworks_bls12381 G1Point.hash_to_curve, RFC 9380 "
            f"BLS12381G1_XMD:SHA-256_SSWU_RO_, {MSG_LEN} B message, DST {DST.decode()}",
            "Tsm_bls_g1_impl": "G1Point * Scalar, random point and scalar",
            "Tpa_bls_g1_impl": "G1Point + G1Point, random points",
            "Tsenc_impl": f"pycryptodome AES-128-GCM encrypt_and_digest, {SYM_LEN} B, fresh "
            "key + 96-bit nonce per iteration (cipher object creation included)",
            "Tsdec_impl": f"pycryptodome AES-128-GCM decrypt_and_verify, {SYM_LEN} B (cipher "
            "object creation included)",
            "Tmi_impl": "gmpy2.invert(a, q), a uniform in [1, q-1], q = P-256 group order",
            "not_implemented": "Tex, Tpk(enc): DECISIONS.md D7 (ask first)",
            "gc": "disabled inside timed loops",
            "raw_csv_columns": _harness.RAW_FIELDS,
        },
        TESTBED_NOTES,
        out,
    )
    allt = _harness.run_all(comparison_benches(bls), runs, n, warmup, out, meta,
                            progress=not args.quiet)  # fmt: skip
    data = meta.finish()
    _harness.print_medians(allt, "µs")
    print(f"\nvalid: {data['valid']}  invalid runs: {data['invalid_runs'] or 'none'}")
    print(f"wrote {out}/run1..{runs}.csv and meta.json")


if __name__ == "__main__":
    main()

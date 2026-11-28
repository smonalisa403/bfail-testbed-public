"""E1 — primitive and composite-step benchmarks, Option A (docs/METHODOLOGY.md).

Primitives (one timed call per iteration, fresh random input prepared before timing):
  Th (SHA-256 = bfail.hashing.H, stdlib hashlib, D9) at the configured sizes, cross-checked with
  pycryptodome and the ``cryptography`` package; Tecm_fixed (k·G); Tecm_var (k·P); Teca (P+Q);
  Tmm / Tmadd (gmpy2, mod q); Tpd (decode + validate compressed point); Trng (32 random bytes);
  Tlookup (dict and sqlite store); T_sig_ra (ECDSA-P256 verify of σ_V);
  T_timer (empty call: timer + call overhead, never subtracted).
Comparison primitives (used by other schemes, not by B-FAIL; same harness, listed before the
composites):
  Tbp         optimal ate pairing e(P, Q), random P in G1, Q in G2, BLS12-381
              (py_arkworks_bls12381 GT.pairing; optional import — row skipped and recorded in
              meta.json when the library is missing)
  Tex         gmpy2.powmod(b, e, m): m random 3072-bit odd (top bit set), e random 256-bit (top
              bit set), b uniform in [0, m)
  Tmi         gmpy2.invert(a, n), n = P-256 group order, a uniform in [1, n-1]
  Taes_enc    AES-256-GCM encrypt_and_digest, 128 B, random 32 B key, 12 B nonce; fresh cipher
  Taes_dec    AES-256-GCM decrypt_and_verify of the same;                    object per call
  Tecies_enc  ECIES on P-256 (pycryptodome, D8 table for R = e·G): R = e·G, Z = e·PK,
              K = SHA-256(x(Z) || 00000001) (SEC 1 v2 sec. 3.6.1 ANSI-X9.63 KDF, one block = 32 B),
              AES-256-GCM over 128 B; output R (33 B compressed) || nonce || ct || tag = 189 B.
              Ephemeral scalar e and nonce are drawn before timing, like every E1 input.
  Tecies_dec  decode + validate R, Z = sk·R, same KDF, AES-256-GCM decrypt_and_verify
Composite protocol steps without network (bfail.protocol, untouched):
  C_login, C_vehicle_step1, C_rsu_step2, C_rsu_step3, C_rsu_step4, C_rsu_steps2_4, C_vehicle_step5.
  Inputs come from one untimed handshake chain per iteration (SK == SK' asserted outside timing).

TESTBED: a local credential store (dict / sqlite) replaces the Hyperledger Fabric lookup.
TESTBED ASSUMPTION (D4): the OBU stores PU_V and σ_V besides ⟨PID_V, M_V, N_V, O_V⟩.
Output: results/raw/<host>/primitives/<UTC>/run<r>.csv (run, primitive, param, iter, ns)
        + meta.json.

Usage:  python bench/primitives.py [--warmup 100] [-n 1000] [--runs 5] [--store-size 1000]
"""

from __future__ import annotations

import argparse
import hashlib
import secrets
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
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
from Crypto.Hash import SHA256 as PCD_SHA256  # noqa: E402
from Crypto.Random import get_random_bytes  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402

from bfail import ec, hashing, params, protocol  # noqa: E402
from bfail.config import Config, load_config  # noqa: E402
from bfail.encoding import cat, id_from_name, is_infinity, point_to_wire, ser  # noqa: E402
from bfail.entities import (  # noqa: E402
    Msg1,
    Msg2,
    OBUState,
    RSUAuthState,
    RSUState,
    VehicleAuthState,
    VehicleRecord,
    VehicleSession,
)
from bfail.store import DictStore, SqliteStore  # noqa: E402

try:  # optional: only Tbp needs it; every other row runs without it
    import py_arkworks_bls12381 as BLS  # noqa: E402
except ImportError:  # pragma: no cover - depends on the host
    BLS = None

TESTBED_NOTES = [
    "TESTBED: local credential store (dict / sqlite) replaces the Hyperledger Fabric lookup.",
    "TESTBED ASSUMPTION (D4): OBU stores PU_V and sigma_V besides <PID_V, M_V, N_V, O_V>.",
    "Comparison rows Tbp, Tex, Tmi, Taes_enc/dec, Tecies_enc/dec are not used by B-FAIL.",
    "T_timer = empty call through the same harness; reported, never subtracted.",
    "Composite steps: pure protocol functions, no network; inputs from an untimed chain.",
]

Q = gmpy2.mpz(params.q)

EX_MOD_BITS = 3072  # Tex modulus size
EX_EXP_BITS = 256  # Tex exponent size
SYM_LEN = 128  # AES / ECIES plaintext (bytes)
AES_KEY_LEN = 32  # AES-256
GCM_NONCE_LEN = 12
GCM_TAG_LEN = 16
ECIES_KDF_COUNTER = b"\x00\x00\x00\x01"  # SEC 1 v2 sec. 3.6.1, first (only) 32-byte block


def rand_scalar() -> int:
    return secrets.randbelow(params.q - 1) + 1


def rand_point() -> Any:
    return ec.mul_fixed(rand_scalar())


# --- setup (untimed) ------------------------------------------------------------------------------


@dataclass
class Vehicle:
    id_v: bytes
    pin: str
    obu: OBUState
    record: VehicleRecord


@dataclass
class World:
    pu_ra: Any
    rsu: RSUState
    vehicles: list[Vehicle]
    dict_store: DictStore
    sqlite_store: SqliteStore


def build_world(store_size: int, sqlite_path: Path) -> World:
    """RA init, RSU-A registration and ``store_size`` vehicle registrations (secrets RNG)."""
    ra = protocol.ra_init(rand_scalar())
    rsu, _ = protocol.register_rsu(ra, id_from_name("RSU-A"), rand_scalar(), 0)
    vehicles: list[Vehicle] = []
    seen: set[bytes] = set()
    while len(vehicles) < store_size:
        id_v = secrets.token_bytes(params.ID_LEN)
        if id_v in seen:
            continue
        seen.add(id_v)
        pin = "".join(str(secrets.randbelow(10)) for _ in range(4))
        obu, rec = protocol.register_vehicle(
            ra, id_v, rand_scalar(), pin, secrets.token_bytes(params.R1_LEN)
        )
        vehicles.append(Vehicle(id_v, pin, obu, rec))
    ds = DictStore()
    ds.preload(v.record for v in vehicles)
    sq = SqliteStore(sqlite_path)
    sq.preload(v.record for v in vehicles)
    return World(ra.pu_ra, rsu, vehicles, ds, sq)


# --- composite chains -----------------------------------------------------------------------------


@dataclass
class Chain:
    """One complete handshake's inputs/intermediates, computed outside timing."""

    veh: Vehicle
    sess: VehicleSession
    r_j: int
    t1: int
    msg1: Msg1
    vst: VehicleAuthState
    st2: RSUAuthState
    st3: RSUAuthState
    s_i: int
    t2: int
    msg2: Msg2


class ChainPool:
    """Fresh chains per run; each composite bench walks the pool once (own cursor)."""

    def __init__(self, world: World, delta_t: int, verify_record_sig: bool) -> None:
        self.w = world
        self.delta_t = delta_t
        self.vrs = verify_record_sig
        self.size = 0
        self.chains: list[Chain] = []
        self.cursor: dict[str, int] = {}

    def regen(self, size: int) -> None:
        self.size = size
        self.chains = [self._chain() for _ in range(size)]
        self.cursor = {}

    def _chain(self) -> Chain:
        w = self.w
        veh = w.vehicles[secrets.randbelow(len(w.vehicles))]
        sess = protocol.obu_login(veh.obu, veh.id_v, veh.pin)
        r_j = rand_scalar()
        t1 = 1_800_000_000 + secrets.randbelow(1_000_000)  # fixed-width Unix seconds, passed in
        msg1, vst = protocol.vehicle_step1(sess, w.rsu.pu_r_enc, r_j, t1)
        st2 = protocol.rsu_step2(
            w.rsu, msg1, t1, self.delta_t, w.dict_store,
            verify_record_sig=self.vrs, pu_ra=w.pu_ra,
        )  # fmt: skip
        st3 = protocol.rsu_step3(w.rsu, msg1, st2)
        s_i = rand_scalar()
        t2 = t1
        msg2, sk = protocol.rsu_step4(w.rsu, st3, s_i, t2)
        sk_p = protocol.vehicle_step5(vst, msg2, t2, self.delta_t)
        if sk != sk_p:
            raise AssertionError("SK != SK' in benchmark input chain")
        return Chain(veh, sess, r_j, t1, msg1, vst, st2, st3, s_i, t2, msg2)

    def taker(self, name: str) -> Callable[[], Chain]:
        def take() -> Chain:
            i = self.cursor.get(name, 0)
            self.cursor[name] = i + 1
            return self.chains[i % self.size]

        return take


# --- benches --------------------------------------------------------------------------------------


def _sha_crypto(m: bytes) -> bytes:
    h = hashes.Hash(hashes.SHA256())
    h.update(m)
    return h.finalize()


def primitive_benches(w: World, sizes: list[int]) -> list[Bench]:
    b: list[Bench] = [_harness.timer_bench()]
    for s in sizes:

        def mk(s: int = s) -> bytes:
            return secrets.token_bytes(s)

        b.append(Bench("Th", hashing.H, mk, f"{s}B"))
        b.append(Bench("Th_pycryptodome", lambda m: PCD_SHA256.new(m).digest(), mk, f"{s}B"))
        b.append(Bench("Th_cryptography", _sha_crypto, mk, f"{s}B"))
    b += [
        Bench("Tecm_fixed", ec.mul_fixed, rand_scalar),
        Bench("Tecm_var", lambda x: ec.mul_var(x[0], x[1]), lambda: (rand_scalar(), rand_point())),
        Bench("Teca", lambda x: ec.add(x[0], x[1]), lambda: (rand_point(), rand_point())),
        Bench(
            "Tmm",
            lambda x: x[0] * x[1] % Q,
            lambda: (gmpy2.mpz(secrets.randbits(256)), gmpy2.mpz(secrets.randbits(256))),
            "gmpy2 256-bit",
        ),
        Bench(
            "Tmadd",
            lambda x: (x[0] + x[1]) % Q,
            lambda: (gmpy2.mpz(secrets.randbits(256)), gmpy2.mpz(secrets.randbits(256))),
            "gmpy2 256-bit",
        ),
        Bench("Tpd", ec.decode_point, lambda: point_to_wire(rand_point()), "SEC1 33B"),
        # O4 / D13: implementation costs the paper's operation count does not include. They are
        # reported (and used by analysis/check_consistency.py), never folded into Th/Tecm/Teca.
        Bench("Tconv", lambda p: p.xy, rand_point, "affine x,y (1 inversion)"),
        Bench("Tinf", is_infinity, rand_point, "shared constant"),
        Bench("Trng", lambda _x: get_random_bytes(32), lambda: None, "32B"),
    ]
    n_store = f"n={len(w.vehicles)}"

    def rand_id() -> bytes:
        return w.vehicles[secrets.randbelow(len(w.vehicles))].record.id_v

    b.append(Bench("Tlookup", w.dict_store.get, rand_id, f"dict {n_store}"))
    b.append(Bench("Tlookup", w.sqlite_store.get, rand_id, f"sqlite {n_store}"))

    def sig_input() -> tuple[bytes, bytes]:
        rec = w.vehicles[secrets.randbelow(len(w.vehicles))].record
        return cat(rec.id_v, ser(rec.pu_v)), rec.sigma_v

    b.append(
        Bench("T_sig_ra", lambda x: protocol.verify_ra_sig(w.pu_ra, x[0], x[1]), sig_input, "ECDSA")
    )
    return b


# --- comparison primitives (other schemes; not used by B-FAIL) ---------------------------------


def rand_odd_modulus(bits: int = EX_MOD_BITS) -> Any:
    """Uniform odd integer of exactly ``bits`` bits (top and bottom bit set)."""
    return gmpy2.mpz(secrets.randbits(bits) | (1 << (bits - 1)) | 1)


def tex_input() -> tuple[Any, Any, Any]:
    m = rand_odd_modulus()
    e = gmpy2.mpz(secrets.randbits(EX_EXP_BITS) | (1 << (EX_EXP_BITS - 1)))
    return gmpy2.mpz(secrets.randbelow(int(m))), e, m


def tex(x: tuple[Any, Any, Any]) -> Any:
    return gmpy2.powmod(x[0], x[1], x[2])


def tmi(a: Any) -> Any:
    return gmpy2.invert(a, Q)


def aes_enc_input() -> tuple[bytes, bytes, bytes]:
    return (secrets.token_bytes(AES_KEY_LEN), secrets.token_bytes(GCM_NONCE_LEN),
            secrets.token_bytes(SYM_LEN))  # fmt: skip


def aes_enc(x: tuple[bytes, bytes, bytes]) -> tuple[bytes, bytes]:
    """AES-256-GCM encrypt; a fresh cipher object per call."""
    return AES.new(x[0], AES.MODE_GCM, nonce=x[1]).encrypt_and_digest(x[2])


def aes_dec_input() -> tuple[bytes, bytes, bytes, bytes]:
    k, nonce, pt = aes_enc_input()
    ct, tag = aes_enc((k, nonce, pt))
    return k, nonce, ct, tag


def aes_dec(x: tuple[bytes, bytes, bytes, bytes]) -> bytes:
    """AES-256-GCM decrypt + tag verification; raises ValueError on a bad tag."""
    return AES.new(x[0], AES.MODE_GCM, nonce=x[1]).decrypt_and_verify(x[2], x[3])


def ecies_kdf(z: Any) -> bytes:
    """ANSI-X9.63 KDF (SEC 1 v2 sec. 3.6.1) with SHA-256, empty SharedInfo, one 32-byte block."""
    if is_infinity(z):
        raise ValueError("ECIES: shared point is the point at infinity")
    return hashlib.sha256(int(z.x).to_bytes(32, "big") + ECIES_KDF_COUNTER).digest()


def ecies_enc(pk: Any, e: int, nonce: bytes, m: bytes) -> bytes:
    """ECIES-P256 encrypt with ephemeral scalar ``e``: R || nonce || ct || tag."""
    r = ec.mul_fixed(e)
    key = ecies_kdf(ec.mul_var(e, pk))
    ct, tag = AES.new(key, AES.MODE_GCM, nonce=nonce).encrypt_and_digest(m)
    return point_to_wire(r) + nonce + ct + tag


def ecies_dec(sk: int, blob: bytes) -> bytes:
    """ECIES-P256 decrypt; raises ValueError on a bad point or tag."""
    n_pt = len(blob) - GCM_NONCE_LEN - GCM_TAG_LEN - SYM_LEN
    r = ec.decode_point(blob[:n_pt])
    key = ecies_kdf(ec.mul_var(sk, r))
    nonce, rest = blob[n_pt : n_pt + GCM_NONCE_LEN], blob[n_pt + GCM_NONCE_LEN :]
    return AES.new(key, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(
        rest[:-GCM_TAG_LEN], rest[-GCM_TAG_LEN:]
    )


def ecies_enc_input() -> tuple[Any, int, bytes, bytes]:
    """Fresh recipient key, ephemeral scalar, nonce and message (all before timing)."""
    return (rand_point(), rand_scalar(), secrets.token_bytes(GCM_NONCE_LEN),
            secrets.token_bytes(SYM_LEN))  # fmt: skip


def ecies_dec_input() -> tuple[int, bytes]:
    sk = rand_scalar()
    blob = ecies_enc(ec.mul_fixed(sk), rand_scalar(), secrets.token_bytes(GCM_NONCE_LEN),
                     secrets.token_bytes(SYM_LEN))  # fmt: skip
    return sk, blob


def bls_g1_g2(bls: Any) -> tuple[Any, Any]:
    """Random P in G1 and Q in G2 (generator times a uniform scalar mod r)."""

    def s() -> Any:
        return bls.Scalar.from_le_bytes_mod_order(secrets.token_bytes(64))

    return bls.G1Point() * s(), bls.G2Point() * s()


def comparison_benches(bls: Any) -> list[Bench]:
    """Comparison rows; Tbp only when ``bls`` (py_arkworks_bls12381) is available."""
    b: list[Bench] = []
    if bls is not None:
        b.append(Bench("Tbp", lambda x: bls.GT.pairing(x[0], x[1]), lambda: bls_g1_g2(bls),
                       "BLS12-381 ate"))  # fmt: skip
    b += [
        Bench("Tex", tex, tex_input, f"gmpy2 powmod {EX_MOD_BITS}-bit mod, {EX_EXP_BITS}-bit exp"),
        Bench("Tmi", tmi, lambda: gmpy2.mpz(rand_scalar()), "gmpy2 invert mod n (P-256)"),
        Bench("Taes_enc", aes_enc, aes_enc_input, f"AES-256-GCM {SYM_LEN}B"),
        Bench("Taes_dec", aes_dec, aes_dec_input, f"AES-256-GCM {SYM_LEN}B"),
        Bench("Tecies_enc", lambda x: ecies_enc(*x), ecies_enc_input, f"P-256 {SYM_LEN}B"),
        Bench("Tecies_dec", lambda x: ecies_dec(*x), ecies_dec_input, f"P-256 {SYM_LEN}B"),
    ]
    return b


def composite_benches(w: World, pool: ChainPool, delta_t: int, vrs: bool) -> list[Bench]:
    rsu = w.rsu
    store = w.dict_store

    def step2(c: Chain) -> RSUAuthState:
        return protocol.rsu_step2(
            rsu, c.msg1, c.t1, delta_t, store, verify_record_sig=vrs, pu_ra=w.pu_ra
        )

    def steps2_4(c: Chain) -> tuple[Msg2, bytes]:
        st = protocol.rsu_step3(rsu, c.msg1, step2(c))
        return protocol.rsu_step4(rsu, st, c.s_i, c.t2)

    specs: list[tuple[str, Callable[[Chain], Any]]] = [
        ("C_login", lambda c: protocol.obu_login(c.veh.obu, c.veh.id_v, c.veh.pin)),
        # PU_R with its encodings precomputed where it enters (beacon; D13), as in net/
        ("C_vehicle_step1", lambda c: protocol.vehicle_step1(c.sess, rsu.pu_r_enc, c.r_j, c.t1)),
        ("C_rsu_step2", step2),
        ("C_rsu_step3", lambda c: protocol.rsu_step3(rsu, c.msg1, c.st2)),
        ("C_rsu_step4", lambda c: protocol.rsu_step4(rsu, c.st3, c.s_i, c.t2)),
        ("C_rsu_steps2_4", steps2_4),
        ("C_vehicle_step5", lambda c: protocol.vehicle_step5(c.vst, c.msg2, c.t2, delta_t)),
    ]
    return [Bench(name, fn, pool.taker(name), "dict store" if "rsu" in name else "") for
            name, fn in specs]  # fmt: skip


# --- main -----------------------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--config", default=None, help="default: config/testbed.yaml")
    ap.add_argument("--warmup", type=int, default=None, help="default: bench.warmup")
    ap.add_argument("-n", type=int, default=None, help="iterations per run (bench.iterations)")
    ap.add_argument("--runs", type=int, default=None, help="default: bench.runs")
    ap.add_argument("--store-size", type=int, default=1000)
    ap.add_argument("--out", default=None, help="output folder (default results/raw/...)")
    ap.add_argument("-q", "--quiet", action="store_true", help="no per-bench progress lines")
    args = ap.parse_args(argv)

    cfg: Config = load_config(args.config)
    bc = cfg.data.get("bench", {})
    warmup = args.warmup if args.warmup is not None else int(bc.get("warmup", 100))
    n = args.n if args.n is not None else int(bc.get("iterations", 1000))
    runs = args.runs if args.runs is not None else int(bc.get("runs", 5))
    sizes = [int(s) for s in bc.get("hash_sizes", [32, 64, 128, 256])]
    if BLS is None:
        print("NOTE: py_arkworks_bls12381 is not installed; the Tbp row is skipped "
              "(recorded in meta.json).")  # fmt: skip

    out = _harness.out_dir("primitives", args.out)
    meta = sysinfo.Meta(
        "E1 primitives (Option A + comparison rows)",
        cfg,
        {
            "warmup": warmup,
            "iterations_per_run": n,
            "runs": runs,
            "hash_sizes_bytes": sizes,
            "store_size": args.store_size,
            "store_backends": ["dict", "sqlite (file in a temp dir, same backend as the RSU)"],
            "delta_t_seconds": cfg.delta_t,
            "verify_record_sig": cfg.verify_record_sig,
            "rng": "secrets (CSPRNG) for all inputs",
            "Th_impl": "bfail.hashing.H = hashlib.sha256 (D9); pycryptodome/cryptography rows are "
            "cross-checks",
            "Tecm_fixed_impl": ec.FIXED_BASE_IMPL + " (D8)",
            "Tbp_impl": "py_arkworks_bls12381 GT.pairing(P, Q), optimal ate, BLS12-381, random "
            "P in G1, Q in G2"
            if BLS is not None
            else "SKIPPED: py_arkworks_bls12381 not installed",
            "Tex_impl": f"gmpy2.powmod(b, e, m), m uniform odd {EX_MOD_BITS}-bit (top bit set), "
            f"e uniform {EX_EXP_BITS}-bit (top bit set), b uniform in [0, m); fresh per iteration",
            "Tmi_impl": "gmpy2.invert(a, n), n = P-256 group order, a uniform in [1, n-1]",
            "Taes_impl": f"pycryptodome AES-256-GCM, {SYM_LEN} B message, random {AES_KEY_LEN} B "
            f"key, {GCM_NONCE_LEN} B nonce, fresh cipher object per call (creation included); "
            "dec includes tag verification",
            "Tecies_impl": "P-256 ECIES: enc R = e*G (D8 table), Z = e*PK, K = SHA-256(x(Z) || "
            "00000001) (SEC 1 v2 3.6.1 ANSI-X9.63 KDF, empty SharedInfo), AES-256-GCM "
            f"{SYM_LEN} B, output R(33 B compressed) || nonce || ct || tag; dec decodes + "
            "validates R, Z = sk*R, same KDF, decrypt_and_verify. Fresh recipient key, ephemeral "
            "scalar and nonce drawn before timing.",
            "gc": "disabled inside timed loops",
            "raw_csv_columns": _harness.RAW_FIELDS,
        },
        TESTBED_NOTES,
        out,
    )
    print(f"setup: registering {args.store_size} vehicles (untimed) ...", flush=True)
    with tempfile.TemporaryDirectory() as td:
        world = build_world(args.store_size, Path(td) / "store.sqlite")
        pool = ChainPool(world, cfg.delta_t, cfg.verify_record_sig)
        benches = (
            primitive_benches(world, sizes)
            + comparison_benches(BLS)
            + composite_benches(world, pool, cfg.delta_t, cfg.verify_record_sig)
        )

        def before_run(r: int) -> None:
            print(f"run {r}/{runs}: preparing {warmup + n} handshake chains (untimed) ...",
                  flush=True)  # fmt: skip
            pool.regen(warmup + n)

        allt = _harness.run_all(
            benches, runs, n, warmup, out, meta, progress=not args.quiet, before_run=before_run
        )
        world.sqlite_store.close()
    data = meta.finish()
    _harness.print_medians(allt, "µs")
    print(f"\nvalid: {data['valid']}  invalid runs: {data['invalid_runs'] or 'none'}")
    print(f"wrote {out}/run1..{runs}.csv and meta.json")
    for note in TESTBED_NOTES:
        print(note)


if __name__ == "__main__":
    main()

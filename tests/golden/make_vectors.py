"""Generate tests/golden/handshake_vectors.json from the CURRENT protocol implementation.

Run once against committed code (before an implementation-only change, e.g. D13) and never again
unless the protocol itself is deliberately changed. tests/test_golden.py replays the vectors.

Per handshake (seeded ``random.Random``: allowed in tests only, see protocol.py docstring):
- inputs: PR_RA, PR_R, PR_V, ID_V, PIN, R1, RTS, R_J, S_I, T1, T2
- registration outputs (PU_RA, PU_R, PID_R, C_R, σ_R, PU_V, σ_V, OBU ⟨PID_V, M_V, N_V, O_V⟩)
- login output (ID_V, PR')
- MSG1 and MSG2 wire bytes, SK (RSU), SK' (vehicle)
- the ordered transcript of EVERY SHA-256 input (H and H_q) per phase

Usage:  python tests/golden/make_vectors.py [--n 20] [--seed 20261120]
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
SRC = REPO / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bfail import hashing, messages, params, protocol  # noqa: E402
from bfail.encoding import id_from_name, point_to_wire, ser  # noqa: E402

OUT = Path(__file__).resolve().parent / "handshake_vectors.json"


def draw_inputs(rng: random.Random) -> dict[str, Any]:
    def scalar() -> int:
        return rng.randrange(1, params.q)

    t1 = 1_795_000_000 + rng.randrange(0, 10_000_000)
    return {
        "pr_ra": scalar(),
        "pr_r": scalar(),
        "pr_v": scalar(),
        "id_r": id_from_name("RSU-B").hex(),
        "id_v": rng.randbytes(params.ID_LEN).hex(),
        "pin": f"{rng.randrange(0, 10_000):04d}",
        "r1": rng.randbytes(params.R1_LEN).hex(),
        "rts": t1 - rng.randrange(1, 1_000_000),
        "r_j": scalar(),
        "s_i": scalar(),
        "t1": t1,
        "t2": t1 + rng.randrange(0, 2),
        "delta_t": 2,
    }


class Transcript:
    """Records every SHA-256 input, grouped by phase, by wrapping hashing._sha256."""

    def __init__(self) -> None:
        self.phases: dict[str, list[str]] = {}
        self._phase = ""
        self._orig: Callable[[bytes], bytes] = hashing._sha256

    def phase(self, name: str) -> None:
        self._phase = name
        self.phases.setdefault(name, [])

    def __enter__(self) -> Transcript:
        orig = self._orig

        def rec(data: bytes) -> bytes:
            self.phases[self._phase].append(bytes(data).hex())
            return orig(data)

        hashing._sha256 = rec
        return self

    def __exit__(self, *exc: object) -> None:
        hashing._sha256 = self._orig


def run_handshake(inp: dict[str, Any]) -> dict[str, Any]:
    """Run registration, login and Steps 1–5 on ``inp``; return all outputs + hash transcript."""
    id_v = bytes.fromhex(inp["id_v"])
    with Transcript() as tr:
        tr.phase("registration")
        ra = protocol.ra_init(inp["pr_ra"])
        rsu, rsu_rec = protocol.register_rsu(
            ra, bytes.fromhex(inp["id_r"]), inp["pr_r"], inp["rts"]
        )
        obu, rec = protocol.register_vehicle(
            ra, id_v, inp["pr_v"], inp["pin"], bytes.fromhex(inp["r1"])
        )
        tr.phase("login")
        sess = protocol.obu_login(obu, id_v, inp["pin"])
        tr.phase("vehicle_step1")
        msg1, vst = protocol.vehicle_step1(sess, rsu.pu_r, inp["r_j"], inp["t1"])
        msg1_b = messages.encode_msg1(msg1)
        rx1 = messages.decode_msg1(msg1_b)  # the RSU works on the decoded wire message
        tr.phase("rsu_step2")
        st2 = protocol.rsu_step2(rsu, rx1, inp["t1"], inp["delta_t"], {id_v: rec})
        tr.phase("rsu_step3")
        st3 = protocol.rsu_step3(rsu, rx1, st2)
        tr.phase("rsu_step4")
        msg2, sk = protocol.rsu_step4(rsu, st3, inp["s_i"], inp["t2"])
        msg2_b = messages.encode_msg2(msg2)
        rx2 = messages.decode_msg2(msg2_b)
        tr.phase("vehicle_step5")
        sk_p = protocol.vehicle_step5(vst, rx2, inp["t2"], inp["delta_t"])
    return {
        "registration": {
            "pu_ra": ser(ra.pu_ra).hex(),
            "pu_r": ser(rsu.pu_r).hex(),
            "pid_r": rsu.pid_r.hex(),
            "c_r": rsu.c_r.hex(),
            "sigma_r": rsu.sigma_r.hex(),
            "rsu_record": [rsu_rec.c_r.hex(), rsu_rec.pid_r.hex(), rsu_rec.rts],
            "pu_v": ser(rec.pu_v).hex(),
            "sigma_v": rec.sigma_v.hex(),
            "obu": [obu.pid_v.hex(), obu.m_v.hex(), obu.n_v.hex(), obu.o_v.hex()],
        },
        "login": {"id_v": sess.id_v.hex(), "pr_v": sess.pr_v, "pu_v": ser(sess.pu_v).hex()},
        "msg1": msg1_b.hex(),
        "msg2": msg2_b.hex(),
        "sk": sk.hex(),
        "sk_p": sk_p.hex(),
        "x_wire": point_to_wire(vst.x).hex(),
        "hash_inputs": tr.phases,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--n", type=int, default=20)
    ap.add_argument("--seed", type=int, default=20261120)
    args = ap.parse_args()
    rng = random.Random(args.seed)
    vectors = []
    for i in range(args.n):
        inp = draw_inputs(rng)
        out = run_handshake(inp)
        if out["sk"] != out["sk_p"]:
            raise SystemExit(f"vector {i}: SK != SK'")
        vectors.append({"i": i, "inputs": inp, "expected": out})
    import subprocess

    commit = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True,
                            text=True).stdout.strip()  # fmt: skip
    dirty = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain", "src/"],
                           capture_output=True, text=True).stdout.strip()  # fmt: skip
    doc = {
        "note": "Golden vectors of the B-FAIL implementation; replayed by tests/test_golden.py. "
        "Generated by tests/golden/make_vectors.py. Do not edit by hand.",
        "generated_from_commit": commit,
        "src_modified_at_generation": bool(dirty),
        "seed": args.seed,
        "n": args.n,
        "vectors": vectors,
    }
    OUT.write_text(json.dumps(doc, indent=1) + "\n")
    print(f"wrote {OUT} ({args.n} handshakes, commit {commit[:10]}, src modified: {bool(dirty)})")


if __name__ == "__main__":
    main()

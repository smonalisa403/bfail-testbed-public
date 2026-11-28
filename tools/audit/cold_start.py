"""First-handshake / idle effects on the protocol step times (no network).

For each of K fresh Python processes: set up RA, RSU and one vehicle (untimed), wait ``--idle``
seconds (like an RSU process that was just started and then waits for the first vehicle), then
time Steps 1–5 with the same pure functions and the same ``perf_counter_ns`` brackets as
src/net/rsu_server.py / vehicle_client.py, for handshake #1 and then ``--more`` back-to-back
handshakes. MSG1/MSG2 go through encode/decode as on the wire. Prints medians (µs) of
handshake #1 over the K processes and of the back-to-back handshakes.

Writes nothing. Usage:  python tools/audit/cold_start.py [-k 10] [--idle 2] [--more 30]
"""

from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

CHILD = r"""
import json, secrets, sys, time
sys.path.insert(0, sys.argv[1])
from bfail import messages, params, protocol
from bfail.encoding import id_from_name
idle, more, gap = float(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])
sc = lambda: secrets.randbelow(params.q - 1) + 1
ra = protocol.ra_init(sc())
rsu, _ = protocol.register_rsu(ra, id_from_name("RSU-B"), sc(), 0)
idv = secrets.token_bytes(20)
obu, rec = protocol.register_vehicle(ra, idv, sc(), "1234", secrets.token_bytes(32))
sess = protocol.obu_login(obu, idv, "1234")
store = {idv: rec}
pc = time.perf_counter_ns
time.sleep(idle)
out = []
for i in range(1 + more):
    now = int(time.time())
    t0 = pc(); m1, vst = protocol.vehicle_step1(sess, rsu.pu_r_enc, sc(), now); s1 = pc() - t0
    m1 = messages.decode_msg1(messages.encode_msg1(m1))
    if i and gap:
        time.sleep(gap)  # idle between MSG1s, as an RSU waiting for the next vehicle
    t0 = pc(); st = protocol.rsu_step2(rsu, m1, now, 2, store); s2 = pc() - t0
    t0 = pc(); st = protocol.rsu_step3(rsu, m1, st); s3 = pc() - t0
    t0 = pc(); m2, sk = protocol.rsu_step4(rsu, st, sc(), now); s4 = pc() - t0
    m2 = messages.decode_msg2(messages.encode_msg2(m2))
    t0 = pc(); skp = protocol.vehicle_step5(vst, m2, now, 2); s5 = pc() - t0
    assert sk == skp
    out.append([s1, s2, s3, s4, s5])
print(json.dumps(out))
"""
NAMES = ["step1", "step2", "step3", "step4", "step5"]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("-k", type=int, default=10, help="fresh processes")
    ap.add_argument("--idle", type=float, default=2.0, help="idle seconds before handshake #1")
    ap.add_argument("--more", type=int, default=30, help="handshakes after #1")
    ap.add_argument("--gap", type=float, default=0.0,
                    help="idle seconds before Step-2 of each later handshake (0 = back to back)")
    args = ap.parse_args(argv)
    first, rest = [], []
    for _ in range(args.k):
        r = subprocess.run([sys.executable, "-c", CHILD, str(REPO / "src"), str(args.idle),
                            str(args.more), str(args.gap)], capture_output=True, text=True,
                           check=True)  # fmt: skip
        rows = json.loads(r.stdout)
        first.append(rows[0])
        rest += rows[1:]
    print(f"{args.k} fresh processes, {args.idle:g} s idle before handshake #1; "
          f"{len(rest)} back-to-back handshakes after it (medians, µs)")  # fmt: skip
    print(f"{'':16s}" + "".join(f"{n:>10s}" for n in NAMES) + f"{'2+3+4':>10s}")
    later = "back-to-back" if not args.gap else f"after {args.gap * 1e3:g} ms idle"
    for label, data in (("handshake #1", first), (later, rest)):
        med = [statistics.median(r[i] for r in data) / 1e3 for i in range(5)]
        s234 = statistics.median((r[1] + r[2] + r[3]) for r in data) / 1e3
        print(f"{label:16s}" + "".join(f"{m:10.1f}" for m in med) + f"{s234:10.1f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

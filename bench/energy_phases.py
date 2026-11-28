"""E5 — energy on the Pi: phase markers for an external USB-C power meter (docs/METHODOLOGY.md, E5).

Runs on the vehicle host (Pi). The meter sits between the PSU and the Pi and logs >= 10 Hz to its
own CSV; this script only runs the phases and writes their UTC start/end to ``markers.json``. The
energy numbers are computed later by ``analysis/energy.py`` from the meter CSV + markers.json.

Sequence (everything set up BEFORE the idle phase, untimed):
  idle       ``energy.idle_seconds`` (>= 60 s): benchmark process loaded (world, inputs, logged-in
             OBU), sleeping
  then each phase runs continuously for ``energy.phase_seconds`` (>= 20 s), with an untimed rest of
  ``energy.gap_seconds`` between phases (not part of any phase):
  primitives Th (SHA-256, 64 B), Tecm_fixed, Tecm_var, Teca, Tmm, Tpd, Trng   (same callables as E1)
  composite  C_login, C_vehicle_step1, C_vehicle_step5                        (OBU-side steps, E1)
  handshake  complete failover authentications with RSU-A on the RSU host, fresh TCP connection
             each (as E2); RSU-A started by the RSU host's agent (D16)
  radio_tx   real MSG1 frames (189 B) written back-to-back on one TCP connection (TCP_NODELAY) to
             the agent's discard sink -> incremental energy per transmitted byte
Inputs are pre-generated (1000 per phase) and used cyclically, so no input generation happens in a
phase; gc is disabled inside each phase.

markers.json: UTC (``time.time``, NTP-synchronised and checked, D16) start/end of the idle phase and
every phase, ops per phase, bytes for radio_tx, trim_s (1 s cut at each edge by the analysis).
Energy per op = (mean P_active - mean P_idle) x phase duration / ops (analysis/energy.py).
The RSU host is mains-powered: "not measured (mains-powered RSU)".

Usage (Pi):  python bench/energy_phases.py [--only Th Tecm_fixed handshake] [--skip-network]
             python bench/energy_phases.py --rehearsal   # short phases, REHEARSAL (not results)
"""

from __future__ import annotations

import argparse
import asyncio
import gc
import json
import socket
import sys
import tempfile
import time
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import _harness  # noqa: E402
import primitives  # noqa: E402
import sysinfo  # noqa: E402

from bfail import messages, protocol  # noqa: E402
from bfail.config import DEFAULT_STATE_DIR, Config, load_config  # noqa: E402
from net.beacon import get_rsu  # noqa: E402
from net.vehicle_client import VehicleClient  # noqa: E402

N_INPUTS = 1000
CPU_PHASES = ["Th", "Tecm_fixed", "Tecm_var", "Teca", "Tmm", "Tpd", "Trng",
              "C_login", "C_vehicle_step1", "C_vehicle_step5"]  # fmt: skip
NET_PHASES = ["handshake", "radio_tx"]
TESTBED_NOTES = [
    "E5 energy: external inline USB-C meter between PSU and Pi; this run only writes phase markers "
    "(UTC); energy is computed by analysis/energy.py from the meter CSV.",
    "Idle baseline: benchmark process loaded but sleeping. Each phase runs continuously; 1 s is "
    "trimmed at each phase edge in the analysis.",
    "Energy per op = (mean P_active - mean P_idle) x phase duration / ops in phase.",
    "RSU host: not measured (mains-powered RSU).",
    "CPU-phase ops include the Python loop overhead around each call (comparable to E1 T_timer).",
    "TESTBED: local credential store replaces the Hyperledger Fabric lookup; OBU stores PU_V and "
    "sigma_V (D4).",
]


def utc(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def cpu_phase_fns(cfg: Config) -> dict[str, tuple[Callable[[Any], Any], Callable[[], Any], str]]:
    """name -> (fn, make_input, param), the same callables E1 times (bench/primitives.py)."""
    td = tempfile.mkdtemp()
    world = primitives.build_world(10, Path(td) / "store.sqlite")
    pool = primitives.ChainPool(world, cfg.delta_t, cfg.verify_record_sig)
    pool.regen(N_INPUTS)
    benches = primitives.primitive_benches(world, [64]) + primitives.composite_benches(
        world, pool, cfg.delta_t, cfg.verify_record_sig
    )
    out = {}
    for b in benches:
        if b.name in CPU_PHASES and (b.name != "Th" or b.param == "64B") and b.name not in out:
            out[b.name] = (b.fn, b.make_input, b.param)
    world.sqlite_store.close()
    return out


def run_cpu_phase(
    fn: Callable[[Any], Any], inputs: list[Any], seconds: float
) -> tuple[int, float, float]:
    n = len(inputs)
    ops = 0
    gc.collect()
    gc.disable()
    try:
        t0 = time.time()
        end = time.perf_counter() + seconds
        while True:
            for _ in range(64):
                fn(inputs[ops % n])
                ops += 1
            if time.perf_counter() >= end:
                break
        t1 = time.time()
    finally:
        gc.enable()
    return ops, t0, t1


async def handshake_phase(cfg: Config, state: str, seconds: float) -> tuple[int, int, float, float]:
    client = VehicleClient(cfg, 0, state)
    client.login()
    beacon = get_rsu(cfg, "A", state)
    ok = fail = 0
    t0 = time.time()
    end = time.perf_counter() + seconds
    while time.perf_counter() < end:
        try:
            await client.handshake("A", beacon=beacon)
            ok += 1
        except Exception:  # counted; the phase continues
            fail += 1
    return ok, fail, t0, time.time()


async def radio_phase(cfg: Config, state: str, seconds: float) -> tuple[int, int, float, float]:
    """Real MSG1 frames (precomputed) written back-to-back to the discard sink."""
    client = VehicleClient(cfg, 0, state)
    client.login()
    beacon = get_rsu(cfg, "A", state)
    assert client.session is not None
    msg1, _ = protocol.vehicle_step1(client.session, beacon.pu_r_enc, 12345, int(time.time()))
    frame = messages.frame(messages.MSG1, messages.encode_msg1(msg1))
    a = cfg.agent
    reader, writer = await asyncio.open_connection(a["host"], a["sink_port"])
    writer.get_extra_info("socket").setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    frames = 0
    t0 = time.time()
    end = time.perf_counter() + seconds
    try:
        while time.perf_counter() < end:
            writer.write(frame)
            await writer.drain()
            frames += 1
        t1 = time.time()
    finally:
        writer.close()
        await writer.wait_closed()
    return frames, len(frame), t0, t1


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--config", default=None, help="default: config/testbed.yaml")
    ap.add_argument("--state", default=str(DEFAULT_STATE_DIR))
    ap.add_argument("--only", nargs="+", default=None, choices=CPU_PHASES + NET_PHASES)
    ap.add_argument("--skip-network", action="store_true", help="no handshake / radio_tx phases")
    ap.add_argument(
        "--rehearsal",
        action="store_true",
        help="idle 5 s, phases 4 s, gaps 1 s; marked REHEARSAL (never paper numbers)",
    )
    ap.add_argument("--out", default=None, help="output folder (default results/raw/...)")
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    e = cfg.energy
    idle_s, phase_s, gap_s = (
        float(e.get("idle_seconds", 60)),
        float(e.get("phase_seconds", 20)),
        float(e.get("gap_seconds", 5)),
    )
    if args.rehearsal:
        idle_s, phase_s, gap_s = 5.0, 4.0, 1.0
    elif idle_s < 60 or phase_s < 20:
        raise SystemExit(
            "docs/METHODOLOGY.md, E5: idle >= 60 s and every phase >= 20 s (use --rehearsal)"
        )
    phases = args.only or (CPU_PHASES + ([] if args.skip_network else NET_PHASES))
    net = [p for p in phases if p in NET_PHASES]
    out = _harness.out_dir("energy", args.out)
    trim_s = float(e.get("trim_seconds", 1.0))

    def body(ag: Any) -> None:
        meta = sysinfo.Meta(
            "E5 energy (phase markers)" + (" REHEARSAL" if args.rehearsal else ""),
            cfg,
            {
                "idle_s": idle_s,
                "phase_s": phase_s,
                "gap_s": gap_s,
                "trim_s": trim_s,
                "phases": phases,
                "inputs_per_phase": f"{N_INPUTS} pre-generated, used cyclically",
                "meter_model": e.get("meter_model", "TBD"),
                "meter_firmware": e.get("meter_firmware", "TBD"),
                "meter_sample_rate_hz_min": 10,
                "rehearsal": args.rehearsal,
                "rsu_host_energy": "not measured (mains-powered RSU)",
                "markers_clock": "time.time() UTC on the Pi (NTP-synchronised, checked, D16)",
            },
            TESTBED_NOTES,
            out,
        )
        print("setup (untimed): building inputs ...", flush=True)
        fns = cpu_phase_fns(cfg)
        inputs = {
            name: [mk() for _ in range(N_INPUTS)]
            for name, (_fn, mk, _p) in fns.items()
            if name in phases
        }
        markers: dict[str, Any] = {
            "rehearsal": args.rehearsal,
            "clock": "UTC from time.time() on the vehicle host (NTP-synchronised, D16)",
            "trim_s": trim_s,
            "host": socket.gethostname(),
            "meter_model": e.get("meter_model", "TBD"),
            "idle": None,
            "phases": [],
        }
        mp = out / "markers.json"
        handles = []
        if ag is not None and "handshake" in net:
            handles.append(ag.start("rsu", rsu="A"))
        if ag is not None and "radio_tx" in net:
            handles.append(ag.start("sink", sub="sink"))
        try:
            before = sysinfo.snapshot()
            print(f"idle {idle_s:g} s (process loaded, sleeping) ...", flush=True)
            t0 = time.time()
            time.sleep(idle_s)
            t1 = time.time()
            markers["idle"] = {"start_utc": utc(t0), "end_utc": utc(t1), "start_unix": t0,
                               "end_unix": t1, "duration_s": t1 - t0}  # fmt: skip
            mp.write_text(json.dumps(markers, indent=1))
            for name in phases:
                time.sleep(gap_s)
                extra: dict[str, Any] = {}
                if name in fns:
                    fn, _mk, param = fns[name]
                    ops, a, b = run_cpu_phase(fn, inputs[name], phase_s)
                    extra["param"] = param
                elif name == "handshake":
                    ops, fail, a, b = asyncio.run(handshake_phase(cfg, args.state, phase_s))
                    extra.update(failed=fail, connection="fresh TCP connection per handshake")
                else:
                    ops, size, a, b = asyncio.run(radio_phase(cfg, args.state, phase_s))
                    extra.update(frame_bytes=size, bytes=ops * size, frame="real MSG1 frame")
                markers["phases"].append(
                    {"name": name, "start_utc": utc(a), "end_utc": utc(b), "start_unix": a,
                     "end_unix": b, "duration_s": b - a, "ops": ops, **extra}
                )  # fmt: skip
                mp.write_text(json.dumps(markers, indent=1))
                print(f"  {name:16s} {b - a:6.2f} s  {ops:10d} ops", flush=True)
            meta.add_run(1, before, sysinfo.snapshot(), file="markers.json")
        finally:
            for h in handles:
                ag.stop(h)
        meta.finish(phases=len(markers["phases"]))

    if net:
        import _agent

        with _agent.split_session(cfg, args.state, "energy", out) as ag:
            body(ag)
    else:
        body(None)
    print(f"wrote {out}/markers.json and meta.json")
    print("Next: copy the meter CSV into this folder as meter.csv (unchanged), then on the Mac: "
          "python analysis/energy.py <this folder>")  # fmt: skip


if __name__ == "__main__":
    main()

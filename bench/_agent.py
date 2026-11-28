"""Vehicle-host (Pi) side of the RSU-host agent protocol (bench/rsu_agent.py, DECISIONS.md D16).

``split_session`` is what every split-mode experiment uses:
  1. connect to ``rsu_host_agent.host:port`` (a B-FAIL port; never SSH);
  2. ``hello``: config sha256, git commit and beacon fingerprint must equal the RSU host's;
  3. Pi<->Mac clock offset (NTP-style exchange over the same connection, best of 20 by RTT);
     |offset| > clock.max_offset_ms refuses the run (if clock.require_sync);
  4. ``begin`` the RSU-host run folder ``<exp>_rsu/<run_id>`` (run_id = this host's run folder
     name, so the two folders are paired after the USB transfer);
  5. yields the Agent; ``end`` on exit (the agent stops anything still running).
The peer offset and pairing go into ``sysinfo.SESSION`` and so into every meta.json of the run.
"""

from __future__ import annotations

import contextlib
import json
import socket
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import sysinfo

from bfail.config import Config
from net.cred_export import beacon_fingerprint


class AgentError(RuntimeError):
    pass


class Agent:
    def __init__(self, cfg: Config, timeout_s: float = 300.0) -> None:
        a = cfg.agent
        self.addr = (a["host"], a["port"])
        try:
            self.sock = socket.create_connection(self.addr, timeout=10)
        except OSError as exc:
            raise AgentError(
                f"RSU-host agent not reachable at {a['host']}:{a['port']} ({exc}). On the Mac: "
                "python bench/rsu_agent.py"
            ) from None
        self.sock.settimeout(timeout_s)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.f = self.sock.makefile("rwb")

    def call(self, cmd: str, **kw: Any) -> dict[str, Any]:
        self.f.write((json.dumps({"cmd": cmd, **kw}) + "\n").encode())
        self.f.flush()
        line = self.f.readline()
        if not line:
            raise AgentError(f"agent closed the connection during {cmd!r}")
        rep = json.loads(line)
        if not rep.get("ok"):
            raise AgentError(f"agent refused {cmd!r}: {rep.get('error')}")
        return rep

    def start(self, role: str, **params: Any) -> int:
        return int(self.call("start", role=role, **params)["handle"])

    def mark(self, name: str, delay_ns: int = 0, duration_ns: int = 0) -> dict[str, Any]:
        return self.call("mark", name=name, delay_ns=int(delay_ns), duration_ns=int(duration_ns))

    def stop(self, handle: int) -> dict[str, Any]:
        return self.call("stop", handle=handle)

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.f.close()
            self.sock.close()

    def __enter__(self) -> Agent:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


def peer_offset(ag: Agent, n: int = 20) -> dict[str, Any]:
    """RSU-host clock minus this host's clock (ms), from the exchange with the smallest RTT."""
    best: tuple[int, float, str] | None = None
    for _ in range(n):
        t0 = time.time_ns()
        rep = ag.call("time")
        t3 = time.time_ns()
        rtt = t3 - t0
        off = rep["t_ns"] - (t0 + t3) / 2
        if best is None or rtt < best[0]:
            best = (rtt, off, rep["host"])
    assert best is not None
    return {
        "peer_host": best[2],
        "offset_ms": best[1] / 1e6,
        "rtt_ms": best[0] / 1e6,
        "samples": n,
        "method": "time.time_ns exchange over the agent port; best of n by RTT; "
        "offset = RSU host - vehicle host (error <= rtt/2)",
    }


def hello(ag: Agent, cfg: Config, state_dir: str | Path) -> dict[str, Any]:
    git = sysinfo.git_info()
    return ag.call(
        "hello",
        config_sha256=cfg.sha256,
        commit=git.get("commit"),
        dirty=git.get("dirty"),
        beacon_fp=beacon_fingerprint(state_dir),
        host=socket.gethostname(),
    )


@contextlib.contextmanager
def split_session(
    cfg: Config, state_dir: str | Path, exp: str, out: Path
) -> Iterator[Agent]:
    """Connect, verify, measure the peer offset, open the paired RSU-host run (see module doc)."""
    with Agent(cfg) as ag:
        mac = hello(ag, cfg, state_dir)
        peer = peer_offset(ag)
        lim = cfg.clock["max_offset_ms"]
        print(
            f"RSU host {mac['host']}: config/commit/beacon match; clock offset "
            f"{peer['offset_ms']:+.3f} ms (rtt {peer['rtt_ms']:.3f} ms, limit {lim:g} ms)",
            flush=True,
        )
        if abs(peer["offset_ms"]) > lim and cfg.clock["require_sync"]:
            raise SystemExit(
                f"Pi<->Mac clock offset {peer['offset_ms']:+.1f} ms exceeds {lim:g} ms: run "
                "refused (D16). Re-sync NTP on both hosts."
            )
        sysinfo.SESSION.update(
            mode="split (two hosts, D16)",
            role="vehicle host",
            rsu_host=mac["host"],
            rsu_host_commit=mac["commit"],
            rsu_host_cores=mac.get("cores"),
            peer_clock=peer,
            run_id=out.name,
        )
        rep = ag.call(
            "begin", exp=exp, run_id=out.name, vehicle_host=socket.gethostname(),
            vehicle_dir=str(out),
        )  # fmt: skip
        sysinfo.SESSION["rsu_host_dir"] = rep["dir"]
        print(f"RSU-host run folder: {rep['dir']}", flush=True)
        ok = False
        try:
            yield ag
            ok = True
        finally:
            try:
                ag.call("end", extra={"vehicle_host_completed": ok})
            except (AgentError, OSError) as exc:
                print(f"WARNING: agent end failed: {exc}", file=sys.stderr)

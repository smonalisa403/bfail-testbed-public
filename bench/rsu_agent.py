"""RSU-host agent for Phase 2 two-host runs (DECISIONS.md D16) — runs on the Mac.

The Pi (vehicle host) and the Mac (RSU host) are operated separately: no SSH, no rsync, no remote
shell. The Mac operator starts this agent ONCE; every split-mode experiment on the Pi then connects
to it on the B-FAIL control port ``rsu_host_agent.port`` and asks it to start / stop the RSU side.
Only the fixed roles below exist; the agent never runs a command it is sent.

Control protocol: one JSON object per line over TCP, reply ``{"ok": true, ...}`` or
``{"ok": false, "error": "..."}``. Commands:
  hello   compare config sha256, git commit and the beacon fingerprint (RSU public keys) of both
          hosts; any mismatch is an error (wrong code / config / credentials on the USB stick)
  time    this host's time.time_ns() (Pi-side NTP-style offset measurement, bench/_agent.py)
  clock   this host's clock check (bench/clockcheck.py)
  begin   EXP RUN_ID: create results/raw/<this host>/<EXP>_rsu/<RUN_ID>/ and its meta.json
          (the clock check runs here; an unsynchronised clock refuses the run)
  start   ROLE + params -> handle, returned only when the RSU side is ready (ports / workers):
            rsu            net.rsu_server --rsu A|B [--workers W] [--allow-kill] --csv SUB/rsu_X.csv
            failover_rsus  bench/failover.py rsus (RSU-B long-lived + RSU-A respawn loop, E3)
            storm_rsus     bench/storm.py rsus (E4a)
            sink           discard server on rsu_host_agent.sink_port (E5 radio phase)
  mark    NAME [delay_ns duration_ns]: window on THIS host's perf_counter_ns (lo = receipt + delay,
          hi = lo + duration) appended to marks.json. Used for RSU CPU windows in E4c / E4d
          (error = one-way network latency, recorded as such).
  stop    HANDLE: SIGTERM (the RSU writes its CSV), wait, report the files
  end     finish meta.json
If the Pi's control connection drops, every process it started is stopped and meta.json records
``aborted``. Peers: loopback, or the IPs in ``rsu_host_agent.allow_from`` (the Pi).

Usage (Mac):  python bench/rsu_agent.py [--config PATH] [--state state] [--results-root DIR]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import signal
import socket
import socketserver
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import _harness  # noqa: E402
import clockcheck  # noqa: E402
import sysinfo  # noqa: E402

from bfail.config import DEFAULT_STATE_DIR, Config, load_config  # noqa: E402
from net.cred_export import beacon_fingerprint  # noqa: E402

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,80}$")
ROLES = ("rsu", "failover_rsus", "storm_rsus", "sink")
TESTBED_NOTES = [
    "RSU host side of a two-host run, started by bench/rsu_agent.py on request of the vehicle host "
    "over the B-FAIL control port (D16); no SSH / remote shell.",
    "TESTBED: local credential store (dict) replaces the Hyperledger Fabric lookup.",
    "RSU per-step times use this host's perf_counter_ns only; they are joined with the vehicle "
    "host's rows on hs_id after the USB transfer (bench/split_join.py).",
]


class AgentFail(Exception):
    pass


def _name(v: Any, what: str) -> str:
    s = str(v)
    if not NAME_RE.match(s):
        raise AgentFail(f"invalid {what}: {s!r}")
    return s


@dataclass
class Proc:
    handle: int
    role: str
    popen: subprocess.Popen[bytes]
    dir: Path
    cmd: list[str]
    before: dict[str, Any]
    log: Any


@dataclass
class RunCtx:
    exp: str
    run_id: str
    dir: Path
    meta: sysinfo.Meta
    procs: dict[int, Proc] = field(default_factory=dict)
    k: int = 0


class Agent:
    def __init__(self, cfg: Config, state: Path, root: Path) -> None:
        self.cfg = cfg
        self.state = state
        self.root = root
        self.host = socket.gethostname()
        self.run: RunCtx | None = None
        self.next_handle = 1

    # --- helpers ---------------------------------------------------------------------------------

    def _py(self, *args: str) -> list[str]:
        return [sys.executable, *args]

    def _common(self) -> list[str]:
        return ["--state", str(self.state), "--config", str(self.cfg.path)]

    def _need_run(self) -> RunCtx:
        if self.run is None:
            raise AgentFail("no run: send 'begin' first")
        return self.run

    def _wait_ready(self, p: subprocess.Popen[bytes], files: list[Path], ports: list[str]) -> None:
        deadline = time.monotonic() + 60
        while not all(f.exists() for f in files):
            if p.poll() is not None:
                raise AgentFail(f"process exited during start-up (code {p.returncode})")
            if time.monotonic() > deadline:
                raise AgentFail(f"not ready within 60 s (waiting for {[f.name for f in files]})")
            time.sleep(0.05)
        for name in ports:
            ep = self.cfg.rsu(name)
            _harness.wait_port(ep.host, ep.port, timeout_s=30)

    # --- commands --------------------------------------------------------------------------------

    def hello(self, req: dict[str, Any]) -> dict[str, Any]:
        git = sysinfo.git_info()
        mine = {
            "host": self.host,
            "config_sha256": self.cfg.sha256,
            "commit": git.get("commit"),
            "dirty": git.get("dirty"),
            "beacon_fp": beacon_fingerprint(self.state),
            "python": sys.version.split()[0],
            "cores": _harness.cores(),
        }
        bad = [
            f"{k}: vehicle host {req.get(k)} != RSU host {mine[k]}"
            for k in ("config_sha256", "commit", "beacon_fp")
            if req.get(k) != mine[k]
        ]
        if bad:
            raise AgentFail("hosts do not match — " + "; ".join(bad))
        return mine

    def begin(self, req: dict[str, Any], peer: str) -> dict[str, Any]:
        if self.run is not None:
            raise AgentFail(f"run {self.run.exp}/{self.run.run_id} still open; send 'end' first")
        exp = _name(req.get("exp"), "experiment")
        run_id = _name(req.get("run_id"), "run id")
        d = self.root / self.host / f"{exp}_rsu" / run_id
        if d.exists() and any(d.iterdir()):
            raise AgentFail(f"{d} already exists and is not empty")
        d.mkdir(parents=True, exist_ok=True)
        try:
            meta = sysinfo.Meta(
                f"{exp} (RSU host, agent)",
                self.cfg,
                {
                    "vehicle_host": req.get("vehicle_host"),
                    "vehicle_host_ip": peer,
                    "vehicle_run_id": run_id,
                    "vehicle_run_dir": req.get("vehicle_dir"),
                    "processes": [],
                },
                TESTBED_NOTES,
                d,
            )
        except SystemExit as exc:  # clock not synchronised -> run refused
            raise AgentFail(str(exc)) from None
        self.run = RunCtx(exp, run_id, d, meta)
        return {"dir": str(d), "clock": meta.data["clock"]}

    def start(self, req: dict[str, Any]) -> dict[str, Any]:
        run = self._need_run()
        role = str(req.get("role"))
        if role not in ROLES:
            raise AgentFail(f"unknown role {role!r} (allowed: {ROLES})")
        sub = _name(req["sub"], "subfolder") if req.get("sub") else ""
        d = run.dir / sub if sub else run.dir
        d.mkdir(parents=True, exist_ok=True)
        files: list[Path]
        ports: list[str]
        if role == "rsu":
            rsu = str(req.get("rsu", "A")).upper()
            if rsu not in ("A", "B"):
                raise AgentFail("rsu must be A or B")
            w = int(req.get("workers", 1))
            if not 1 <= w <= 64:
                raise AgentFail("workers must be 1..64")
            allow_kill = bool(req.get("allow_kill", False))
            cmd = self._py("-m", "net.rsu_server", "--rsu", rsu, *self._common())
            cmd += ["--csv", str(d / f"rsu_{rsu}.csv"), "--workers", str(w)]
            if allow_kill:
                cmd.append("--allow-kill")
            files = [
                d / (f"rsu_{rsu}.json" if w == 1 else f"rsu_{rsu}_w{i}.json") for i in range(w)
            ]
            ports = [rsu]
        elif role == "failover_rsus":
            cmd = self._py(str(REPO / "bench" / "failover.py"), "rsus", *self._common())
            cmd += ["--rsu-b-csv", str(d / "rsu_B.csv"), "--log", str(d / "rsus.log")]
            files, ports = [d / "rsu_B.json"], ["A", "B"]
        elif role == "storm_rsus":
            cmd = self._py(str(REPO / "bench" / "storm.py"), "rsus", *self._common())
            cmd += ["--out", str(d)]
            w = self.cfg.storm_rsu_b_workers
            files = [d / ("rsu_B.json" if w == 1 else f"rsu_B_w{i}.json") for i in range(w)]
            ports = ["A", "B"]
        else:  # sink
            a = self.cfg.agent
            cmd = self._py(str(Path(__file__).resolve()), "sink", "--config", str(self.cfg.path))
            cmd += ["--host", a["host"], "--port", str(a["sink_port"])]
            cmd += ["--out", str(d / "sink.json")]
            files, ports = [d / "sink.json"], []
        log = (d / f"{role}.log").open("a")
        before = sysinfo.snapshot()
        p = subprocess.Popen(cmd, env=_harness.child_env(), stdout=log, stderr=subprocess.STDOUT)
        try:
            self._wait_ready(p, files, ports)
        except AgentFail:
            self._terminate(p)
            log.close()
            raise
        h = self.next_handle
        self.next_handle += 1
        run.procs[h] = Proc(h, role, p, d, cmd, before, log)
        run.meta.data["params"]["processes"].append(
            {"handle": h, "role": role, "sub": sub, "cmd": cmd, "pid": p.pid,
             "utc": sysinfo.utc_now()}  # fmt: skip
        )
        run.meta.write()
        print(f"[agent] started {role} (handle {h}, pid {p.pid}) -> {d}", flush=True)
        return {"handle": h, "dir": str(d), "pid": p.pid}

    def mark(self, req: dict[str, Any]) -> dict[str, Any]:
        recv = time.perf_counter_ns()
        run = self._need_run()
        lo = recv + int(req.get("delay_ns", 0))
        m = {
            "name": _name(req.get("name"), "mark name"),
            "recv_ns": recv,
            "lo_ns": lo,
            "hi_ns": lo + int(req.get("duration_ns", 0)),
            "utc": sysinfo.utc_now(),
            "clock": "perf_counter_ns of the RSU host (same clock as the RSU rows' t_rx_abs)",
        }
        mp = run.dir / "marks.json"
        marks = json.loads(mp.read_text()) if mp.exists() else []
        marks.append(m)
        mp.write_text(json.dumps(marks, indent=1))
        return m

    @staticmethod
    def _terminate(p: subprocess.Popen[bytes]) -> int | None:
        if p.poll() is None:
            p.send_signal(signal.SIGTERM)
        try:
            p.wait(timeout=60)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
        return p.returncode

    def stop(self, req: dict[str, Any]) -> dict[str, Any]:
        run = self._need_run()
        h = int(req.get("handle", -1))
        pr = run.procs.pop(h, None)
        if pr is None:
            raise AgentFail(f"unknown handle {h}")
        rc = self._terminate(pr.popen)
        pr.log.close()
        run.k += 1
        run.meta.add_run(
            run.k, pr.before, sysinfo.snapshot(), role=pr.role, dir=str(pr.dir), returncode=rc
        )
        files = sorted(str(p.relative_to(run.dir)) for p in pr.dir.rglob("*") if p.is_file())
        print(f"[agent] stopped {pr.role} (handle {h}, rc {rc})", flush=True)
        return {"returncode": rc, "files": files}

    def end(self, req: dict[str, Any], aborted: bool = False) -> dict[str, Any]:
        run = self._need_run()
        for h in list(run.procs):
            self.stop({"handle": h})
        extra = dict(req.get("extra") or {})
        run.meta.finish(aborted=aborted, **extra)
        self.run = None
        print(f"[agent] {'ABORTED' if aborted else 'finished'} {run.exp}/{run.run_id}", flush=True)
        return {"dir": str(run.dir)}

    def dispatch(self, req: dict[str, Any], peer: str) -> dict[str, Any]:
        cmd = req.get("cmd")
        if cmd == "hello":
            return self.hello(req)
        if cmd == "time":
            return {"t_ns": time.time_ns(), "host": self.host}
        if cmd == "clock":
            return {"clock": clockcheck.check(self.cfg)}
        if cmd == "begin":
            return self.begin(req, peer)
        if cmd == "start":
            return self.start(req)
        if cmd == "mark":
            return self.mark(req)
        if cmd == "stop":
            return self.stop(req)
        if cmd == "end":
            return self.end(req)
        raise AgentFail(f"unknown command {cmd!r}")


def make_handler(agent: Agent, allow: set[str]) -> type[socketserver.StreamRequestHandler]:
    class Handler(socketserver.StreamRequestHandler):
        def handle(self) -> None:
            peer = self.client_address[0]
            if not (peer in allow or peer.startswith("127.") or peer == "::1"):
                print(f"[agent] REFUSED connection from {peer} (not in allow_from)", flush=True)
                self.wfile.write(b'{"ok": false, "error": "peer not allowed"}\n')
                return
            print(f"[agent] vehicle host connected from {peer}", flush=True)
            try:
                for line in self.rfile:
                    try:
                        req = json.loads(line)
                        rep = {"ok": True, **agent.dispatch(req, peer)}
                    except (AgentFail, ValueError, KeyError, TypeError, OSError) as exc:
                        rep = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
                    self.wfile.write((json.dumps(rep, default=str) + "\n").encode())
                    self.wfile.flush()
            finally:
                if agent.run is not None:
                    print("[agent] control connection closed with a run open: stopping it")
                    agent.end({}, aborted=True)
                print(f"[agent] {peer} disconnected; waiting for the next run", flush=True)

    return Handler


# --- E5 radio sink --------------------------------------------------------------------------------


def run_sink(host: str, port: int, out: Path) -> None:
    """Discard server: counts received bytes; writes ``out`` at start (ready) and on SIGTERM."""
    stats = {"bytes": 0, "connections": 0, "host": host, "port": port}

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        stats["connections"] += 1
        try:
            while True:
                b = await reader.read(65536)
                if not b:
                    break
                stats["bytes"] += len(b)
        finally:
            writer.close()

    async def main() -> None:
        server = await asyncio.start_server(handle, host, port)
        out.write_text(json.dumps(stats))
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, stop.set)
        await stop.wait()
        server.close()
        out.write_text(json.dumps(stats))

    asyncio.run(main())


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("mode", nargs="?", default="serve", choices=["serve", "sink"])
    ap.add_argument("--config", default=None, help="default: config/testbed.yaml")
    ap.add_argument("--state", default=str(DEFAULT_STATE_DIR))
    ap.add_argument("--results-root", default=str(_harness.results_root()))
    ap.add_argument("--host", default=None, help="sink: bind host")
    ap.add_argument("--port", type=int, default=None, help="sink: port")
    ap.add_argument("--out", default=None, help="sink: stats JSON")
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    if args.mode == "sink":
        run_sink(args.host, args.port, Path(args.out))
        return
    a = cfg.agent
    res = clockcheck.check(cfg)
    print(clockcheck.describe(res))
    agent = Agent(cfg, Path(args.state).resolve(), Path(args.results_root).resolve())
    print(f"beacon fingerprint {beacon_fingerprint(agent.state)[:16]}  config {cfg.sha256[:12]}  "
          f"commit {str(sysinfo.git_info().get('commit'))[:10]}")  # fmt: skip
    socketserver.TCPServer.allow_reuse_address = True
    handler = make_handler(agent, set(a["allow_from"]))
    with socketserver.TCPServer((a["host"], a["port"]), handler) as srv:
        allow = a["allow_from"] or "loopback only"
        print(
            f"RSU-host agent on {a['host']}:{a['port']} (allow_from {allow})"
            f"; results -> {agent.root}/{agent.host}/<exp>_rsu/<run>. Ctrl-C to stop.",
            flush=True,
        )
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            if agent.run is not None:
                agent.end({}, aborted=True)


if __name__ == "__main__":
    main()

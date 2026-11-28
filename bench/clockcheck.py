"""Clock check before every experiment, on BOTH hosts (DECISIONS.md D16).

Prints the NTP synchronisation status and the clock offset, and returns them for ``meta.json``.
Every experiment calls ``require(cfg)`` through ``sysinfo.Meta`` and REFUSES to start if the clock
is not synchronised (``clock.require_sync``, default true).

Two independent sources, same code on macOS (RSU host) and Raspberry Pi OS (vehicle host):
1. Daemon status (OS tool):
   - Linux / Pi: ``chronyc tracking`` (Leap status, System time offset) if chrony is installed,
     else ``timedatectl show -p NTPSynchronized``;
   - macOS: no daemon status without admin rights (``timed``) -> "n/a"; synchronisation is judged
     from the measured offset alone (stated in the output).
2. Measured offset: an SNTP query (RFC 4330, stdlib UDP) to ``clock.ntp_server`` (the SAME server
   on both hosts), ``clock.samples`` samples, the sample with the smallest round-trip delay is
   used. offset_ms > 0 means this host is BEHIND the server.

Synchronised = daemon status is not "unsynchronised" AND the SNTP query succeeded AND
|offset| <= ``clock.max_offset_ms`` (default 100 ms; T1/T2 are whole seconds with ΔT = 2 s and E5
trims 1 s at every phase edge, so 100 ms is far inside both).

The Pi-to-Mac offset is measured separately over the RSU-host agent's port (bench/_agent.py,
``peer_offset``) by every split-mode run and stored in the Pi's meta.json (``session.peer_clock``).

Usage:  python bench/clockcheck.py [--config PATH] [--peer]     # exit code 1 if not synchronised
"""

from __future__ import annotations

import argparse
import json
import platform
import re
import shutil
import socket
import struct
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bfail.config import Config, load_config  # noqa: E402

NTP_EPOCH_DELTA = 2_208_988_800  # seconds from 1900-01-01 to 1970-01-01


# --- SNTP -----------------------------------------------------------------------------------------


def _to_ntp(t_ns: int) -> bytes:
    s, ns = divmod(t_ns, 1_000_000_000)
    return struct.pack("!II", s + NTP_EPOCH_DELTA, (ns << 32) // 1_000_000_000)


def _from_ntp(b: bytes) -> int:
    s, frac = struct.unpack("!II", b)
    return (s - NTP_EPOCH_DELTA) * 1_000_000_000 + (frac * 1_000_000_000 >> 32)


def parse_sntp_reply(reply: bytes, t1_ns: int, t4_ns: int) -> dict[str, Any]:
    """Offset/delay from one reply (RFC 4330): t1 sent, t2 server rx, t3 server tx, t4 received."""
    if len(reply) < 48:
        raise ValueError(f"short SNTP reply ({len(reply)} B)")
    stratum = reply[1]
    if stratum == 0:
        raise ValueError("kiss-of-death / unsynchronised server (stratum 0)")
    t2 = _from_ntp(reply[32:40])
    t3 = _from_ntp(reply[40:48])
    offset = ((t2 - t1_ns) + (t3 - t4_ns)) / 2
    delay = (t4_ns - t1_ns) - (t3 - t2)
    return {"offset_ms": offset / 1e6, "delay_ms": delay / 1e6, "stratum": stratum}


def sntp_query(server: str, samples: int = 4, timeout_s: float = 2.0) -> dict[str, Any]:
    """Best (smallest delay) of ``samples`` SNTP exchanges; raises OSError/ValueError on failure."""
    # every address DNS returns (pool.ntp.org: several servers), samples spread over them, so one
    # dead / rate-limiting server cannot fail the check; 0.2 s between packets (no bursts)
    infos = socket.getaddrinfo(server, 123, type=socket.SOCK_DGRAM)
    v4_first = sorted(infos, key=lambda i: i[0] != socket.AF_INET)
    addrs = list(dict.fromkeys(i[4][:2] for i in v4_first))
    best: dict[str, Any] | None = None
    errors: list[str] = []
    for k in range(max(1, samples, len(addrs))):
        addr = addrs[k % len(addrs)]
        if k:
            time.sleep(0.2)
        with socket.socket(socket.AF_INET6 if ":" in addr[0] else socket.AF_INET,
                           socket.SOCK_DGRAM) as s:  # fmt: skip
            s.settimeout(timeout_s)
            pkt = bytearray(48)
            pkt[0] = 0x23  # LI 0, version 4, mode 3 (client)
            t1 = time.time_ns()
            pkt[40:48] = _to_ntp(t1)
            try:
                s.sendto(bytes(pkt), addr)
                reply, _ = s.recvfrom(512)
            except OSError as exc:
                errors.append(type(exc).__name__)
                continue
            t4 = time.time_ns()
        try:
            r = parse_sntp_reply(reply, t1, t4)
            r["server_addr"] = addr[0]
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if best is None or r["delay_ms"] < best["delay_ms"]:
            best = r
    if best is None:
        raise OSError(f"no SNTP reply from {server} ({', '.join(errors) or 'unknown'})")
    best.update(server=server, samples=k + 1, failed_samples=len(errors), addresses=len(addrs))
    return best


# --- daemon status --------------------------------------------------------------------------------


def _run(*cmd: str) -> str | None:
    if shutil.which(cmd[0]) is None:
        return None
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout if r.returncode == 0 else None


def parse_chronyc_tracking(text: str) -> dict[str, Any]:
    """``chronyc tracking`` -> synchronized (Leap status Normal), offset_ms (+ = behind NTP)."""
    out: dict[str, Any] = {"tool": "chronyc tracking"}
    m = re.search(r"^Leap status\s*:\s*(.+)$", text, re.M)
    leap = m.group(1).strip() if m else ""
    out["leap_status"] = leap
    out["synchronized"] = leap == "Normal"
    m = re.search(r"^System time\s*:\s*([\d.]+) seconds (fast|slow) of NTP time", text, re.M)
    if m:
        v = float(m.group(1)) * 1e3
        # fast = local clock ahead of NTP -> negative offset (same sign convention as SNTP)
        out["offset_ms"] = -v if m.group(2) == "fast" else v
    m = re.search(r"^Reference ID\s*:\s*(.+)$", text, re.M)
    if m:
        out["reference"] = m.group(1).strip()
    return out


def parse_timedatectl(text: str) -> dict[str, Any]:
    v = text.strip().lower()
    return {"tool": "timedatectl NTPSynchronized", "synchronized": v == "yes", "raw": v}


def daemon_status() -> dict[str, Any]:
    if platform.system() == "Linux":
        t = _run("chronyc", "tracking")
        if t:
            return parse_chronyc_tracking(t)
        t = _run("timedatectl", "show", "-p", "NTPSynchronized", "--value")
        if t is not None:
            return parse_timedatectl(t)
        return {"tool": "n/a", "synchronized": None, "note": "no chronyc / timedatectl"}
    if platform.system() == "Darwin":
        return {
            "tool": "n/a",
            "synchronized": None,
            "note": "macOS timed status needs admin rights; judged from the measured SNTP offset",
        }
    return {"tool": "n/a", "synchronized": None}


# --- check ----------------------------------------------------------------------------------------


def check(cfg: Config | None) -> dict[str, Any]:
    """Daemon status + SNTP offset; never raises (failures are part of the result)."""
    c = cfg.clock if cfg is not None else Config({}, Path("-"), "").clock
    res: dict[str, Any] = {
        "utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "host": socket.gethostname(),
        "required": c["require_sync"],
        "max_offset_ms": c["max_offset_ms"],
        "daemon": daemon_status(),
        "sntp": None,
    }
    reasons: list[str] = []
    if res["daemon"].get("synchronized") is False:
        reasons.append(f"daemon reports NOT synchronised ({res['daemon'].get('tool')})")
    if not c["ntp_server"]:
        reasons.append("clock.ntp_server not set: offset not measured")
    else:
        try:
            res["sntp"] = sntp_query(c["ntp_server"], c["samples"])
            off = res["sntp"]["offset_ms"]
            if abs(off) > c["max_offset_ms"]:
                reasons.append(f"|offset| {abs(off):.1f} ms > max {c['max_offset_ms']:g} ms")
        except (OSError, ValueError) as exc:
            res["sntp"] = {"error": str(exc), "server": c["ntp_server"]}
            reasons.append(f"SNTP query failed: {exc}")
    res["offset_ms"] = (res["sntp"] or {}).get("offset_ms")
    res["synchronized"] = not reasons
    res["reason"] = "; ".join(reasons) or "ok"
    return res


def _cache_path() -> Path:
    return REPO / "results" / "raw" / socket.gethostname() / "clock" / "last_check.json"


def cached_check(cfg: Config | None) -> dict[str, Any]:
    """``check``, but a SUCCESSFUL result younger than ``clock.cache_s`` (default 120 s) with the
    same server and limit is reused (marked ``cached_age_s``). Avoids bursts of NTP queries when a
    bench creates many meta.json files in a row (pool.ntp.org drops bursts)."""
    c = cfg.clock if cfg is not None else Config({}, Path("-"), "").clock
    p = _cache_path()
    try:
        old = json.loads(p.read_text())
        age = time.time() - float(old["_unix"])
        same = (old.get("sntp") or {}).get("server") == c["ntp_server"] and old.get(
            "max_offset_ms"
        ) == c["max_offset_ms"]
        if old.get("synchronized") and same and 0 <= age <= c["cache_s"]:
            old["cached_age_s"] = round(age, 1)
            old["required"] = c["require_sync"]
            return old
    except (OSError, ValueError, KeyError):
        pass
    res = check(cfg)
    if res["synchronized"]:
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps({**res, "_unix": time.time()}, default=str))
        except OSError:
            pass
    return res


def require(cfg: Config | None) -> dict[str, Any]:
    """``check``; if not synchronised and ``clock.require_sync`` -> SystemExit (run refused)."""
    res = cached_check(cfg)
    if not res["synchronized"] and res["required"]:
        raise SystemExit(
            f"CLOCK NOT SYNCHRONISED on {res['host']}: {res['reason']}. Run refused "
            "(DECISIONS.md D16). Fix NTP (see docs/PHASE2_RUNBOOK.md) and retry."
        )
    return res


def describe(res: dict[str, Any]) -> str:
    d = res["daemon"]
    s = res.get("sntp") or {}
    lines = [
        f"host {res['host']}  UTC {res['utc']}",
        f"  daemon : {d.get('tool')}  synchronized={d.get('synchronized')}"
        + (f"  offset {d['offset_ms']:+.3f} ms" if d.get("offset_ms") is not None else "")
        + (f"  ({d['note']})" if d.get("note") else ""),
    ]
    if "offset_ms" in s:
        lines.append(
            f"  SNTP   : {s['server']} ({s['server_addr']}, stratum {s['stratum']})  "
            f"offset {s['offset_ms']:+.3f} ms  delay {s['delay_ms']:.3f} ms  "
            f"(best of {s['samples']})"
        )
    else:
        lines.append(f"  SNTP   : {s.get('error', 'not measured')}")
    lines.append(
        f"  => {'SYNCHRONISED' if res['synchronized'] else 'NOT SYNCHRONISED'}"
        f" (max |offset| {res['max_offset_ms']:g} ms): {res['reason']}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--config", default=None, help="default: config/testbed.yaml")
    ap.add_argument(
        "--peer",
        action="store_true",
        help="vehicle host: also measure the offset to the RSU host via its agent port",
    )
    ap.add_argument("--json", action="store_true", help="print the full result as JSON")
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    res = check(cfg)
    print(describe(res))
    ok = res["synchronized"]
    if args.peer:
        import _agent

        try:
            with _agent.Agent(cfg) as ag:
                peer = _agent.peer_offset(ag)
            res["peer"] = peer
            print(
                f"  peer   : RSU host {peer['peer_host']}  offset {peer['offset_ms']:+.3f} ms "
                f"(RSU host minus this host)  rtt {peer['rtt_ms']:.3f} ms"
            )
            if abs(peer["offset_ms"]) > cfg.clock["max_offset_ms"]:
                print(f"  => peer offset exceeds {cfg.clock['max_offset_ms']:g} ms")
                ok = False
        except (OSError, _agent.AgentError) as exc:
            print(f"  peer   : agent not reachable ({exc})")
            ok = False
    if args.json:
        print(json.dumps(res, indent=1, default=str))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Load ``config/testbed.yaml`` and fingerprint it (sha256 of the raw file, for meta.json).

The same code runs on the laptop and the Pi; only this file changes between Phase 1 and Phase 2.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG = REPO_ROOT / "config" / "testbed.yaml"
EXAMPLE_CONFIG = REPO_ROOT / "config" / "testbed.example.yaml"
DEFAULT_STATE_DIR = REPO_ROOT / "state"


@dataclass(frozen=True)
class RSUEndpoint:
    id: str
    host: str
    port: int


@dataclass(frozen=True)
class Config:
    data: dict[str, Any]
    path: Path
    sha256: str

    def rsu(self, name: str) -> RSUEndpoint:
        """Endpoint of RSU "A" or "B"."""
        key = {"A": "rsu_a", "B": "rsu_b"}.get(name.upper())
        if key is None:
            raise ValueError(f"RSU must be A or B, got {name!r}")
        r = self.data[key]
        return RSUEndpoint(id=str(r["id"]), host=str(r["host"]), port=int(r["port"]))

    @property
    def delta_t(self) -> int:
        return int(self.data["protocol"]["delta_t_seconds"])

    @property
    def verify_record_sig(self) -> bool:
        return bool(self.data["protocol"].get("verify_record_sig", False))

    @property
    def replay_cache(self) -> bool:
        """D1 replay cache (testbed addition); default OFF."""
        return bool(self.data["protocol"].get("replay_cache", False))

    @property
    def beacon_mode(self) -> str:
        return str(self.data.get("beacon", {}).get("mode", "static"))

    # --- failover (E3) ---------------------------------------------------------------------------

    @property
    def failover(self) -> dict[str, Any]:
        return dict(self.data.get("failover", {}))

    @property
    def hb_intervals_ms(self) -> list[int]:
        return [int(v) for v in _as_list(self.failover.get("hb_interval_ms", [100]))]

    @property
    def hb_miss_counts(self) -> list[int]:
        return [int(v) for v in _as_list(self.failover.get("hb_miss_count", [3]))]

    @property
    def detect_on_close(self) -> list[bool]:
        """Sweep values; false = silent failure (main scenario), true = best case."""
        return [bool(v) for v in _as_list(self.failover.get("detect_on_close", [False, True]))]

    def failover_trials(self, detect_on_close: bool) -> int:
        """Trials per combination: ``trials_silent`` (detect_on_close=false, default 200) and
        ``trials_close`` (true, default 100). The old single ``trials`` key is rejected."""
        f = self.failover
        if "trials" in f and "trials_silent" not in f and "trials_close" not in f:
            raise ValueError(
                "failover.trials was replaced by failover.trials_silent and failover.trials_close "
                "(see config/testbed.example.yaml)"
            )
        key, default = ("trials_close", 100) if detect_on_close else ("trials_silent", 200)
        v = int(f.get(key, default))
        if v < 1:
            raise ValueError(f"failover.{key} must be >= 1, got {v}")
        return v

    @property
    def login_on_failover(self) -> bool:
        return bool(self.failover.get("login_on_failover", False))

    @property
    def kill_delay_ms(self) -> tuple[int, int]:
        lo, hi = self.failover.get("kill_delay_ms", [200, 1000])
        if not 0 <= int(lo) <= int(hi):
            raise ValueError(f"failover.kill_delay_ms must satisfy 0 <= lo <= hi: {lo, hi}")
        return int(lo), int(hi)

    @property
    def detect_timeout_ms(self) -> int:
        return int(self.failover.get("detect_timeout_ms", 5000))

    @property
    def rsu_b_warm_rate(self) -> float:
        """D14: background auth/s on RSU-B for E3's loaded condition (default 200; fixed from
        Phase 2's E4d: lowest rate whose RSU step medians are within 10 % of E2 warm)."""
        if "rsu_b_background_rate" in self.failover:
            raise ValueError(
                "failover.rsu_b_background_rate was replaced by failover.rsu_b_warm_rate (D14)"
            )
        v = float(self.failover.get("rsu_b_warm_rate", 200))
        if v <= 0:
            raise ValueError(f"failover.rsu_b_warm_rate must be > 0, got {v}")
        return v

    @property
    def rsu_b_background_rates(self) -> list[float]:
        """D14: E3 RSU-B background loads: [0, rsu_b_warm_rate] auth/s."""
        return [0.0, self.rsu_b_warm_rate]

    @property
    def rsu_b_background_warmup_ms(self) -> int:
        """D14: background load runs this long before the first trial of a warm block."""
        return int(self.failover.get("rsu_b_background_warmup_ms", 1000))

    # --- handshake (E2) --------------------------------------------------------------------------

    @property
    def handshake_cold_total(self) -> int:
        """D14: handshakes in total (over all runs) for each cold gap (default 1000)."""
        v = int(self.section("handshake").get("cold_handshakes", 1000))
        if v < 1:
            raise ValueError(f"handshake.cold_handshakes must be >= 1, got {v}")
        return v

    @property
    def handshake_gaps_ms(self) -> list[int]:
        """D14: untimed sleep before every E2 handshake; 0 = warm, > 0 = cold."""
        v = [int(x) for x in _as_list(self.section("handshake").get("gap_ms", [0, 500]))]
        if any(x < 0 for x in v):
            raise ValueError(f"handshake.gap_ms must be >= 0, got {v}")
        return v

    @property
    def restart_delay_ms(self) -> int:
        """Delay before the bench restarts a killed RSU-A (keeps it off the CPU during failover)."""
        v = int(self.failover.get("restart_delay_ms", 1000))
        if v < 0:
            raise ValueError(f"failover.restart_delay_ms must be >= 0, got {v}")
        return v

    # --- scalability (E4) ------------------------------------------------------------------------

    def section(self, name: str) -> dict[str, Any]:
        v = self.data.get(name) or {}
        if not isinstance(v, dict):
            raise ValueError(f"config section {name!r} must be a mapping")
        return dict(v)

    @property
    def storm_n(self) -> list[int]:
        return [int(v) for v in _as_list(self.section("storm").get("n_vehicles", [1, 10]))]

    @property
    def storm_trials(self) -> int:
        return int(self.section("storm").get("trials", 10))

    @property
    def storm_rsu_b_workers(self) -> int:
        return int(self.section("storm").get("rsu_b_workers", 1))

    @property
    def storm_settle_ms(self) -> int:
        return int(self.section("storm").get("settle_ms", 300))

    @property
    def storm_release_ms(self) -> int:
        """Lead time between 'all MSG1 precomputed' and the common release instant t0."""
        return int(self.section("storm").get("release_ms", 100))

    @property
    def storm_timeout_s(self) -> float:
        return float(self.section("storm").get("vehicle_timeout_s", 30))

    @property
    def storm_rsu_a_restart_ms(self) -> int:
        return int(self.section("storm").get("rsu_a_restart_ms", 3000))

    def load_processes(self, section: str) -> int | None:
        """``<section>.load_processes``: int, or None for 'auto' (decided by the bench)."""
        v = self.section(section).get("load_processes", "auto")
        return None if v in (None, "auto") else int(v)

    @property
    def store_scale_sizes(self) -> list[int]:
        return [int(v) for v in _as_list(self.section("store_scale").get("sizes", [1000]))]

    @property
    def store_scale_backends(self) -> list[str]:
        return [str(v) for v in _as_list(self.section("store_scale").get("backends", ["dict"]))]

    # --- E4d load vs latency --------------------------------------------------------------------

    @property
    def load_latency(self) -> dict[str, Any]:
        return self.section("load_latency")

    @property
    def load_latency_rates(self) -> list[float]:
        v = [
            float(x)
            for x in _as_list(self.load_latency.get("rates", [0, 20, 50, 100, 200, 400, 800]))
        ]
        if any(x < 0 for x in v):
            raise ValueError(f"load_latency.rates must be >= 0, got {v}")
        return v

    # --- D15 connections / D16 two-host operation / E5 energy ------------------------------------

    @property
    def load_handshakes_per_connection(self) -> int:
        """D15: handshakes per persistent TCP connection for background/load traffic (E3 background,
        E4c load, E4d load). Measured handshakes always use a fresh connection."""
        v = int(self.section("connections").get("load_handshakes_per_connection", 100))
        if v < 1:
            raise ValueError(f"connections.load_handshakes_per_connection must be >= 1, got {v}")
        return v

    @property
    def clock(self) -> dict[str, Any]:
        """D16 clock check: ``require_sync`` (default true), ``ntp_server``, ``max_offset_ms``."""
        c = self.section("clock")
        return {
            "require_sync": bool(c.get("require_sync", True)),
            # "" or null = do not query (offset not measured -> not synchronised)
            "ntp_server": str(c.get("ntp_server", "pool.ntp.org") or ""),
            "max_offset_ms": float(c.get("max_offset_ms", 100)),
            "samples": int(c.get("samples", 4)),
            "cache_s": float(c.get("cache_s", 120)),  # reuse a successful check this long
        }

    @property
    def agent(self) -> dict[str, Any]:
        """D16 RSU-host agent (control port on the Mac; the Pi connects to it)."""
        a = self.section("rsu_host_agent")
        allow = a.get("allow_from") or []
        return {
            "host": str(a.get("host", "127.0.0.1")),
            "port": int(a.get("port", 9010)),
            "allow_from": [str(x) for x in _as_list(allow)],
            "sink_port": int(a.get("sink_port", 9011)),
        }

    @property
    def energy(self) -> dict[str, Any]:
        return self.section("energy")

    @property
    def throughput(self) -> dict[str, Any]:
        return self.section("throughput")

    def throughput_workers(self, cores: int) -> list[int]:
        """``throughput.workers``: list, or 'auto' = 1, 2, 4, … ≤ cores, plus cores itself."""
        v = self.throughput.get("workers", "auto")
        if v in (None, "auto"):
            out, w = [], 1
            while w <= cores:
                out.append(w)
                w *= 2
            if out[-1] != cores:
                out.append(cores)
            return out
        return [int(x) for x in _as_list(v)]


def _as_list(v: Any) -> list[Any]:
    return list(v) if isinstance(v, (list, tuple)) else [v]


def sha256_file(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_config(path: str | Path | None = None) -> Config:
    """Load the testbed config (default ``config/testbed.yaml``)."""
    p = Path(path) if path is not None else DEFAULT_CONFIG
    if not p.exists():
        raise FileNotFoundError(
            f"config not found: {p}. Create it with: cp {EXAMPLE_CONFIG} {DEFAULT_CONFIG}"
        )
    raw = p.read_bytes()
    data = yaml.safe_load(raw)
    if not isinstance(data, dict):
        raise ValueError(f"config {p} is not a YAML mapping")
    return Config(data=data, path=p.resolve(), sha256=hashlib.sha256(raw).hexdigest())

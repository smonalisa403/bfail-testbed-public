"""System information for meta.json (docs/METHODOLOGY.md, "Common rules for every experiment").

Works unchanged on macOS (laptop, RSU host) and on Raspberry Pi OS / Linux (OBU host):
- macOS: ``sysctl``, ``sw_vers``, ``pmset``; frequency governor and throttling are "n/a".
- Linux / Pi: ``lscpu`` / ``/proc/cpuinfo``, ``/proc/meminfo``, ``/etc/os-release``, cpufreq sysfs;
  on the Pi also ``vcgencmd measure_temp`` / ``measure_clock arm`` / ``get_throttled``.

A run is INVALID if ``get_throttled`` before or after it is not 0x0 (Pi only).

Usage:  python bench/sysinfo.py [--config PATH]    # prints the static info + one snapshot as JSON
"""

from __future__ import annotations

import argparse
import importlib.metadata as md
import json
import os
import platform
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bfail.config import Config, load_config  # noqa: E402

NA = "n/a"
CPUFREQ = Path("/sys/devices/system/cpu/cpu0/cpufreq")

# Distribution names of the libraries the stack fixes (README.md, "Hardware and software").
LIBRARIES = (
    "pycryptodome",
    "gmpy2",
    "PyYAML",
    "cryptography",
    "py_arkworks_bls12381",
    "numpy",
    "pandas",
    "matplotlib",
    "pytest",
    "ruff",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _run(*cmd: str, timeout: float = 5.0) -> str | None:
    """stdout of a command, or None if the tool is missing or fails."""
    if shutil.which(cmd[0]) is None:
        return None
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=True)
    except (subprocess.SubprocessError, OSError):
        return None
    return r.stdout.strip()


def _read(path: str | Path) -> str | None:
    try:
        return Path(path).read_text(errors="replace").strip().strip("\x00")
    except OSError:
        return None


# --- libraries ------------------------------------------------------------------------------------


def _dist_version(name: str) -> str:
    for candidate in (name, name.replace("_", "-"), name.lower()):
        try:
            return md.version(candidate)
        except md.PackageNotFoundError:
            continue
    return "not installed"


def libraries() -> dict[str, Any]:
    out: dict[str, Any] = {name: _dist_version(name) for name in LIBRARIES}
    try:
        import gmpy2

        out["gmpy2_backend"] = str(gmpy2.mp_version())
    except Exception as exc:  # pragma: no cover
        out["gmpy2_backend"] = f"unavailable ({type(exc).__name__})"
    try:
        from cryptography.hazmat.backends.openssl import backend

        out["cryptography_openssl"] = str(backend.openssl_version_text())
    except Exception as exc:  # pragma: no cover
        out["cryptography_openssl"] = f"unavailable ({type(exc).__name__})"
    out["hashlib_openssl"] = ssl.OPENSSL_VERSION
    out["sqlite3"] = sqlite3.sqlite_version
    out["all_distributions"] = dict(
        sorted(
            (d.metadata["Name"] or "?", d.version)
            for d in md.distributions()
            if d.metadata["Name"]
        )
    )
    return out


# --- git ------------------------------------------------------------------------------------------


def git_info() -> dict[str, Any]:
    commit = _run("git", "-C", str(REPO), "rev-parse", "HEAD")
    if commit is None:
        return {"commit": None, "dirty": None, "error": "git unavailable or not a repository"}
    status = _run("git", "-C", str(REPO), "status", "--porcelain")
    return {"commit": commit, "dirty": bool(status), "dirty_files": (status or "").splitlines()}


# --- platform-specific static info ---------------------------------------------------------------


def _darwin_static() -> dict[str, Any]:
    def sysctl(key: str) -> str | None:
        return _run("sysctl", "-n", key)

    mem = sysctl("hw.memsize")
    freq = sysctl("hw.cpufrequency")  # absent on Apple Silicon
    batt = _run("pmset", "-g", "batt") or ""
    m = re.search(r"'([^']+)'", batt)
    return {
        "cpu_model": sysctl("machdep.cpu.brand_string") or NA,
        "cores_physical": int(sysctl("hw.physicalcpu") or 0) or NA,
        "cores_logical": int(sysctl("hw.logicalcpu") or 0) or NA,
        # Apple Silicon: perflevel0 = performance cores, perflevel1 = efficiency cores
        "cores_perflevel0": sysctl("hw.perflevel0.physicalcpu") or NA,
        "cores_perflevel1": sysctl("hw.perflevel1.physicalcpu") or NA,
        "ram_bytes": int(mem) if mem else NA,
        "os": f"{_run('sw_vers', '-productName') or 'macOS'} "
        f"{_run('sw_vers', '-productVersion') or ''} "
        f"({_run('sw_vers', '-buildVersion') or ''})".strip(),
        "kernel": _run("uname", "-r") or platform.release(),
        "board_model": sysctl("hw.model") or NA,
        "cpu_freq_nominal_hz": int(freq) if freq else NA,
        "freq_governor": NA,
        "power_source": m.group(1) if m else NA,
        "throttle_check": NA,
    }


def _linux_static() -> dict[str, Any]:
    lscpu = _run("lscpu") or ""
    model = None
    for line in lscpu.splitlines():
        if line.startswith("Model name:"):
            model = line.split(":", 1)[1].strip()
            break
    cpuinfo = _read("/proc/cpuinfo") or ""
    if model is None:
        mm = re.search(r"^(model name|Model)\s*:\s*(.+)$", cpuinfo, re.M)
        model = mm.group(2).strip() if mm else NA
    meminfo = _read("/proc/meminfo") or ""
    mt = re.search(r"^MemTotal:\s+(\d+)\s+kB", meminfo, re.M)
    osr = _read("/etc/os-release") or ""
    pn = re.search(r'^PRETTY_NAME="?([^"\n]+)"?', osr, re.M)
    physical = len(set(re.findall(r"^core id\s*:\s*(\d+)", cpuinfo, re.M))) or os.cpu_count()
    return {
        "cpu_model": model,
        "cores_physical": physical or NA,
        "cores_logical": os.cpu_count() or NA,
        "ram_bytes": int(mt.group(1)) * 1024 if mt else NA,
        "os": pn.group(1) if pn else platform.platform(),
        "kernel": platform.release(),
        "board_model": _read("/proc/device-tree/model") or NA,
        "cpu_freq_min_khz": _read(CPUFREQ / "scaling_min_freq") or NA,
        "cpu_freq_max_khz": _read(CPUFREQ / "scaling_max_freq") or NA,
        "freq_governor": _read(CPUFREQ / "scaling_governor") or NA,
        "power_source": NA,
        "throttle_check": "vcgencmd get_throttled" if shutil.which("vcgencmd") else NA,
    }


def collect_static(cfg: Config | None) -> dict[str, Any]:
    """Host, CPU, RAM, OS, Python, libraries, git and config fingerprint."""
    sysname = platform.system()
    if sysname == "Darwin":
        plat = _darwin_static()
    elif sysname == "Linux":
        plat = _linux_static()
    else:  # pragma: no cover
        plat = {"cpu_model": platform.processor() or NA, "freq_governor": NA, "throttle_check": NA}
    return {
        "hostname": socket.gethostname(),
        "system": sysname,
        "machine": platform.machine(),
        "platform": platform.platform(),
        **plat,
        "python": {
            "version": platform.python_version(),
            "implementation": platform.python_implementation(),
            "build": sys.version,
            "executable": sys.executable,
        },
        "libraries": libraries(),
        "git": git_info(),
        "config_path": str(cfg.path) if cfg is not None else None,
        "config_sha256": cfg.sha256 if cfg is not None else None,
    }


# --- snapshots (before / after every run) --------------------------------------------------------


def parse_throttled(raw: str | None) -> int | None:
    """``"throttled=0x50005"`` → 0x50005; None if unavailable/unparseable."""
    if not raw:
        return None
    m = re.search(r"throttled=(0x[0-9a-fA-F]+)", raw)
    return int(m.group(1), 16) if m else None


def snapshot() -> dict[str, Any]:
    """Volatile state: time, current CPU frequency, Pi temperature / ARM clock / throttle flags."""
    snap: dict[str, Any] = {"utc": utc_now()}
    cur = _read(CPUFREQ / "scaling_cur_freq") if platform.system() == "Linux" else None
    snap["cpu_freq_cur_khz"] = cur or NA
    if shutil.which("vcgencmd"):
        temp = _run("vcgencmd", "measure_temp")
        clock = _run("vcgencmd", "measure_clock", "arm")
        thr = _run("vcgencmd", "get_throttled")
        snap["vcgencmd_measure_temp"] = temp or NA
        snap["vcgencmd_measure_clock_arm"] = clock or NA
        snap["vcgencmd_get_throttled"] = thr or NA
        tv = parse_throttled(thr)
        snap["throttled"] = hex(tv) if tv is not None else NA
    else:
        snap["vcgencmd_measure_temp"] = NA
        snap["vcgencmd_measure_clock_arm"] = NA
        snap["vcgencmd_get_throttled"] = NA
        snap["throttled"] = NA
    return snap


def run_valid(before: dict[str, Any], after: dict[str, Any]) -> tuple[bool, str]:
    """Invalid if ``get_throttled`` before or after is not 0x0 (METHODOLOGY.md); n/a → valid."""
    vals = {
        "before": parse_throttled(before.get("vcgencmd_get_throttled")),
        "after": parse_throttled(after.get("vcgencmd_get_throttled")),
    }
    if all(v is None for v in vals.values()):
        return True, "throttle check n/a on this host"
    bad = {k: hex(v) for k, v in vals.items() if v is not None and v != 0}
    if bad:
        return False, f"get_throttled != 0x0 ({bad})"
    if any(v is None for v in vals.values()):
        return False, "get_throttled missing before or after the run"
    return True, "get_throttled == 0x0 before and after"


# --- meta.json ------------------------------------------------------------------------------------


# D16: per-process context of a two-host (split) run, set once by the split mode before any Meta is
# created (e.g. role, RSU-host run folder, Pi<->Mac clock offset measured over the agent port).
SESSION: dict[str, Any] = {}


class Meta:
    """Builds and (re)writes ``meta.json`` for one experiment folder.

    D16: the clock check (``clockcheck.require``) runs first; if the clock is not synchronised and
    ``clock.require_sync`` is true, the run is REFUSED (SystemExit) before anything is written.
    """

    def __init__(
        self,
        experiment: str,
        cfg: Config | None,
        params: dict[str, Any],
        testbed_notes: list[str],
        out_dir: Path,
        filename: str = "meta.json",
    ) -> None:
        import clockcheck  # bench/ (same folder)

        clock = clockcheck.require(cfg)
        self.path = Path(out_dir) / filename
        self.data: dict[str, Any] = {
            "experiment": experiment,
            "testbed_notes": list(testbed_notes),
            "utc_start": utc_now(),
            "utc_end": None,
            "clock": clock,
            "session": dict(SESSION),
            "host": collect_static(cfg),
            "timer": "time.perf_counter_ns, raw ns per iteration (same-machine clock only)",
            "params": params,
            "snapshot_start": snapshot(),
            "snapshot_end": None,
            "runs": [],
            "valid": None,
        }
        self.write()

    def add_run(
        self, run: int, before: dict[str, Any], after: dict[str, Any], **extra: Any
    ) -> None:
        ok, reason = run_valid(before, after)
        self.data["runs"].append(
            {"run": run, "valid": ok, "reason": reason, "before": before, "after": after, **extra}
        )
        self.write()

    def finish(self, **extra: Any) -> dict[str, Any]:
        self.data["utc_end"] = utc_now()
        self.data["snapshot_end"] = snapshot()
        self.data.update(extra)
        runs = self.data["runs"]
        self.data["valid"] = all(r["valid"] for r in runs) if runs else None
        self.data["invalid_runs"] = [r["run"] for r in runs if not r["valid"]]
        self.write()
        return self.data

    def write(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.data, indent=1, default=str))


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--config", default=None, help="default: config/testbed.yaml")
    args = ap.parse_args(argv)
    try:
        cfg: Config | None = load_config(args.config)
    except FileNotFoundError:
        cfg = None
    info = collect_static(cfg)
    n_dists = len(info["libraries"]["all_distributions"])
    info["libraries"]["all_distributions"] = f"<{n_dists} entries>"
    info["git"].pop("dirty_files", None)
    snap = snapshot()
    print(json.dumps({"static": info, "snapshot": snap, "valid": run_valid(snap, snap)}, indent=1))


if __name__ == "__main__":
    main()

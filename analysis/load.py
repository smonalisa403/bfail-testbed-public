"""Discover and load raw runs: ``results/raw/<host>/<experiment>/<UTC>/`` (docs/METHODOLOGY.md).

Every run folder is checked and either KEPT or EXCLUDED with a printed reason:
- always excluded: no meta.json / required CSV missing (incomplete run); run_all exit code != 0;
  ``meta.valid is False`` or ``invalid_runs`` non-empty (Pi throttled / invalid);
- excluded for ``profile == "full"``, a printed WARNING otherwise (author decision):
  ``git.dirty`` true; host on battery power.
- flagged (WARNING, kept): run made at a commit other than the current HEAD.
- FATAL (``JoinMismatchError``): the run's recorded vehicle/RSU join has unmatched or duplicate
  rows, or a split vehicle-host run was never joined (``join_problems``).

The profile comes from ``profile.json`` written by ``bench/run_all.py``. A folder without it is
``adhoc`` and, like ``quick``, makes every output built from it a DRY RUN.
"""

from __future__ import annotations

import argparse
import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pandas as pd
from stats import sig4

REPO = Path(__file__).resolve().parents[1]
RAW = REPO / "results" / "raw"
SUMMARY = REPO / "results" / "summary"

# experiment folder -> glob patterns that must each match at least one file
REQUIRED: dict[str, list[str]] = {
    "primitives": ["run*.csv"],
    "primitives_cmp": ["run*.csv"],  # E1b comparison primitives (bench/primitives_cmp.py)
    "handshake": ["handshake_run*.csv"],
    "failover": ["failover.csv"],
    "storm": ["storm_trials.csv", "storm_vehicles.csv"],
    "store_scale": ["*_*/run*.csv"],
    "throughput": ["throughput_summary.csv"],
    "wire_sizes": ["frames.csv"],
    "load_latency": ["load_latency_summary.csv", "rate*/probe.csv"],
}


@dataclass
class Run:
    host: str
    experiment: str
    path: Path
    meta: dict[str, Any]
    profile: str
    role: str
    warnings: list[str] = field(default_factory=list)

    @property
    def stamp(self) -> str:
        return self.path.name

    @property
    def commit(self) -> str | None:
        return (self.meta.get("host", {}).get("git") or {}).get("commit")

    @property
    def rel(self) -> str:
        try:
            return str(self.path.relative_to(REPO))
        except ValueError:
            return str(self.path)


def head_commit() -> tuple[str | None, bool]:
    """(HEAD hash, working tree dirty?)."""
    try:
        h = subprocess.run(
            ["git", "-C", str(REPO), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        s = subprocess.run(
            ["git", "-C", str(REPO), "status", "--porcelain"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        return h, bool(s)
    except (OSError, subprocess.SubprocessError):
        return None, False


def host_role(meta: dict[str, Any]) -> str:
    h = meta.get("host", {})
    board = str(h.get("board_model", ""))
    if "Raspberry Pi" in board or (h.get("system") == "Linux" and h.get("machine") == "aarch64"):
        return "pi"
    return "laptop"


class JoinMismatchError(RuntimeError):
    """A kept run's vehicle/RSU join lost or duplicated rows, or a split run was never joined."""


# experiments whose vehicle-host rows are joined with RSU-host rows (bench/split_join.py)
JOINED = ("handshake", "failover", "storm", "throughput", "load_latency")


def join_problems(experiment: str, meta: dict[str, Any]) -> list[str]:
    """Non-zero mismatch counters in ``meta['join']`` (written by the bench join functions).

    Analysis must never build a table from a partially joined run, so any mismatch is fatal
    (raised by ``check_run``), not a warning. A split-mode vehicle-host run of a joined experiment
    without a ``join`` block was never joined and is also fatal."""
    if experiment not in JOINED:
        return []
    j = meta.get("join")
    split_vehicle = str(meta.get("session", {}).get("role", "")) == "vehicle host"
    if not j:
        return ["split run was never joined (run bench/split_join.py)"] if split_vehicle else []
    out: list[str] = []

    def nz(key: str, val: Any) -> None:
        if isinstance(val, (int, float)) and val:
            out.append(f"join {key} = {val}")
        elif isinstance(val, (list, dict)) and val and not all(v == 0 for v in _vals(val)):
            out.append(f"join {key} = {val}")

    for key in (
        "rsu_duplicate_hs_id",
        "rsu_rows_unmatched_non_warmup",
        "trials_ok_unmatched",
        "vehicle_rows_unmatched",
        "rates_without_rsu_rows",
        "points_without_rsu_rows",
        "probe_unjoined",
    ):
        if key in j:
            nz(key, j[key])
    for r, s in (j.get("runs") or {}).items():
        if isinstance(s, dict) and s.get("unmatched"):
            out.append(f"join run {r} unmatched = {s['unmatched']}")
    return out


def _vals(v: Any) -> list[Any]:
    return list(v.values()) if isinstance(v, dict) else list(v)


def check_run(path: Path, head: str | None = None) -> tuple[Run | None, str]:
    """Apply the exclusion rules to one run folder. Returns (Run, "") or (None, reason)."""
    path = Path(path)
    experiment, host = path.parent.name, path.parent.parent.name
    mp = path / "meta.json"
    if not mp.exists():
        return None, "no meta.json (incomplete run)"
    try:
        meta = json.loads(mp.read_text())
    except json.JSONDecodeError as exc:
        return None, f"meta.json unreadable ({exc})"
    for pat in REQUIRED.get(experiment, []):
        if not any(path.glob(pat)):
            return None, f"required file {pat} missing (incomplete run)"
    profile, prof = "adhoc", {}
    pp = path / "profile.json"
    if pp.exists():
        prof = json.loads(pp.read_text())
        profile = str(prof.get("profile", "adhoc"))
        if prof.get("exit_code") not in (0, None):
            return None, f"run_all recorded exit code {prof.get('exit_code')}"
        if "exit_code" not in prof:
            return None, "run_all did not record an exit code (interrupted run)"
    if meta.get("valid") is False or meta.get("invalid_runs"):
        return None, f"invalid / throttled run (invalid_runs={meta.get('invalid_runs')})"
    problems = join_problems(experiment, meta)
    if problems:
        raise JoinMismatchError(f"{_rel(path)}: " + "; ".join(problems))
    run = Run(host, experiment, path, meta, profile, host_role(meta))
    h = meta.get("host", {})
    soft: list[str] = []
    if (h.get("git") or {}).get("dirty"):
        soft.append("git working tree was dirty (dirty=True)")
    if "battery" in str(h.get("power_source", "")).lower():
        soft.append(f"host on battery ({h.get('power_source')})")
    if soft and profile == "full":
        return None, "; ".join(soft)
    run.warnings += [f"{s} — allowed only because profile={profile} (DRY RUN)" for s in soft]
    if head and run.commit and run.commit != head:
        run.warnings.append(f"older than HEAD: made at {run.commit[:10]}, HEAD is {head[:10]}")
    if profile != "full":
        run.warnings.append(f"profile={profile}: outputs built from it are DRY RUN")
    return run, ""


def discover(
    root: Path = RAW,
    experiments: list[str] | None = None,
    hosts: list[str] | None = None,
    verbose: bool = True,
) -> list[Run]:
    """All kept runs under ``root``; prints every exclusion and warning."""
    head, _ = head_commit()
    kept: list[Run] = []
    for p in sorted(Path(root).glob("*/*/*")):
        if not p.is_dir() or p.parent.name == "run_all":
            continue
        if experiments and p.parent.name not in experiments:
            continue
        if hosts and p.parent.parent.name not in hosts:
            continue
        run, reason = check_run(p, head)
        if run is None:
            if verbose:
                print(f"EXCLUDED {_rel(p)}: {reason}")
            continue
        kept.append(run)
    return kept


def select(
    runs: list[Run], experiment: str, role: str | None = None, pinned: list[str] | None = None
) -> list[Run]:
    """Newest kept run per host for ``experiment`` (optionally one role); ``pinned`` folders win."""
    cand = [r for r in runs if r.experiment == experiment and (role is None or r.role == role)]
    if pinned:
        pins = {Path(p).resolve() for p in pinned}
        chosen = [r for r in cand if r.path.resolve() in pins]
        if chosen:
            return chosen
    by_host: dict[str, Run] = {}
    for r in sorted(cand, key=lambda r: r.stamp):
        by_host[r.host] = r
    return list(by_host.values())


def print_warnings(used: list[Run]) -> None:
    for r in used:
        for w in r.warnings:
            print(f"WARNING {r.rel}: {w}")


def is_dry_run(used: list[Run]) -> bool:
    return any(r.profile != "full" for r in used) or not used


def provenance(used: list[Run], tool: str) -> list[str]:
    """Header lines: generator, HEAD commit, input folders (with their commit/profile), DRY RUN."""
    head, dirty = head_commit()
    lines = [
        f"Generated by {tool} — do not edit by hand.",
        f"git HEAD: {head}{' (+ uncommitted changes)' if dirty else ''}",
        "Inputs:",
    ]
    for r in sorted(used, key=lambda r: r.rel):
        lines.append(f"  {r.rel}  (commit {str(r.commit)[:10]}, profile {r.profile})")
    if not used:
        lines.append("  (none)")
    if is_dry_run(used):
        lines.insert(0, "DRY RUN — not paper numbers (quick/adhoc profile or no inputs)")
    return lines


def _rel(p: Path) -> str:
    try:
        return str(p.relative_to(REPO))
    except ValueError:
        return str(p)


# --- readers --------------------------------------------------------------------------------------


def _concat(paths: list[Path], **kw: Any) -> pd.DataFrame:
    frames = [pd.read_csv(p, **kw) for p in paths]
    frames = [f for f in frames if not f.empty]
    return pd.concat(frames, ignore_index=True) if frames else pd.DataFrame()


def read_primitives(run: Run) -> pd.DataFrame:
    """Long format: run, primitive, param, iter, ns."""
    df = _concat(sorted(run.path.glob("run*.csv")), keep_default_na=False)
    return df


# D14 condition labels -----------------------------------------------------------------------------
D14_RATIONALE = (
    "In B-FAIL's network model the backup RSU is the neighbouring RSU serving its own region, "
    "so it is normally busy (warm); cold = light-traffic region (D14)"
)


def gap_label(gap_ms: float) -> str:
    """E2 condition: gap 0 -> warm, > 0 -> cold."""
    return "warm" if float(gap_ms) == 0 else f"cold ({float(gap_ms):g} ms idle)"


def rate_label(rate: float) -> str:
    """E3 condition, labelled by the actual RSU-B background rate (D14), never warm/cold."""
    return f"RSU-B load {float(rate):g}/s"


def read_bgload(run: Run) -> dict[float, dict[str, Any]]:
    """E3 background-load summaries (``bgload_rate<R>.json``, from bench/failover.py), keyed by
    offered rate. Each has ``achieved_rate`` (handshakes started / span, vehicle-host clock),
    ``handshakes`` and ``ok``."""
    out: dict[float, dict[str, Any]] = {}
    for p in sorted(run.path.glob("bgload_rate*.json")):
        d = json.loads(p.read_text())
        out[float(d["rate_target"])] = d
    return out


def achieved_label(rate: float, bg: dict[float, dict[str, Any]]) -> str:
    """E3 condition labelled by the ACHIEVED RSU-B background rate (D14, decided 2026-11-24):
    "RSU-B load <achieved>/s (<offered>/s offered)". 0/s has no background process."""
    if float(rate) == 0:
        return "RSU-B load 0/s"
    d = bg.get(float(rate))
    if not d or d.get("achieved_rate") is None:
        raise ValueError(
            f"no achieved rate recorded for offered RSU-B load {float(rate):g}/s "
            "(bgload_rate*.json missing): refusing to label the condition by the offered rate"
        )
    return f"RSU-B load {sig4(float(d['achieved_rate']))}/s ({float(rate):g}/s offered)"


def read_handshake(run: Run) -> tuple[pd.DataFrame, pd.DataFrame]:
    """(joined vehicle+RSU rows of all runs, ping rows). Runs before D14 have gap_ms = 0."""
    hs = _concat(sorted(run.path.glob("handshake_run*.csv")))
    if not hs.empty and "gap_ms" not in hs:
        hs["gap_ms"] = 0
    ping_p = run.path / "ping.csv"
    ping = pd.read_csv(ping_p) if ping_p.exists() else pd.DataFrame()
    return hs, ping


def read_failover(run: Run) -> pd.DataFrame:
    """failover_joined.csv (with RSU-B rsu_* columns, D14) if present, else failover.csv.

    Runs before D14 have no background load: rsu_b_background_rate = 0 (cold)."""
    jp = run.path / "failover_joined.csv"
    df = pd.read_csv(jp if jp.exists() else run.path / "failover.csv")
    if "rsu_b_background_rate" not in df:
        df["rsu_b_background_rate"] = 0.0
    for c in ("success", "detect_on_close", "login_on_failover"):
        if c in df:
            df[c] = df[c].map(_truthy)
    return df


def read_storm(run: Run) -> dict[str, pd.DataFrame]:
    out = {}
    for name in ("storm_trials", "storm_vehicles", "storm_rsu_trials", "storm_joined"):
        p = run.path / f"{name}.csv"
        out[name] = pd.read_csv(p) if p.exists() else pd.DataFrame()
    return out


def read_store_scale(run: Run) -> pd.DataFrame:
    """Long format with backend and size: run, primitive, param, iter, ns, backend, size."""
    frames = []
    for cell in sorted(run.path.glob("*_*")):
        if not cell.is_dir():
            continue
        backend, _, size = cell.name.partition("_")
        df = _concat(sorted(cell.glob("run*.csv")), keep_default_na=False)
        if df.empty:
            continue
        df["backend"], df["size"] = backend, int(size)
        frames.append(df)
    return pd.concat(frames, ignore_index=True) if frames else pd.DataFrame()


def read_load_latency(run: Run) -> tuple[pd.DataFrame, pd.DataFrame]:
    """E4d: (per-rate summary, probe rows of all rates with an ``offered_rate`` column)."""
    summ = pd.read_csv(run.path / "load_latency_summary.csv")
    frames = []
    for _, r in summ.iterrows():
        p = run.path / str(r["dir"]) / "probe.csv"
        if p.exists():
            df = pd.read_csv(p)
            df["offered_rate"] = float(r["offered_rate"])
            frames.append(df)
    return summ, (pd.concat(frames, ignore_index=True) if frames else pd.DataFrame())


def read_throughput(run: Run) -> pd.DataFrame:
    return pd.read_csv(run.path / "throughput_summary.csv")


def read_wire_sizes(run: Run) -> dict[str, pd.DataFrame]:
    out = {}
    for name in ("frames", "fields", "ip_tcp_overhead"):
        p = run.path / f"{name}.csv"
        out[name] = pd.read_csv(p) if p.exists() else pd.DataFrame()
    return out


def _truthy(v: Any) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes")


def add_common_args(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--raw", default=str(RAW), help="raw results root (default results/raw)")
    ap.add_argument("--out", default=str(SUMMARY), help="output folder (default results/summary)")
    ap.add_argument(
        "--run",
        nargs="+",
        default=None,
        help="pin these run folders instead of the newest per host",
    )


def main() -> None:
    ap = argparse.ArgumentParser(description="List kept / excluded raw runs.")
    add_common_args(ap)
    args = ap.parse_args()
    runs = discover(Path(args.raw))
    print_warnings(runs)
    print(f"\n{len(runs)} kept run folders:")
    for r in runs:
        print(f"  {r.rel:70s} {r.role:6s} {r.profile}")


if __name__ == "__main__":
    main()

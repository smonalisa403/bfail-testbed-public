"""Breakdown of failed E3 failover trials (internal diagnostic; explained in docs/E3_FAILURES.md).

Reads the newest kept vehicle-side failover run (or ``--run DIR``) and writes
``results/summary/E3_failures.json`` and prints:
  - totals (trials, ok, failed, failed %),
  - failures by error class,
  - failures per (RSU-B load, detect_on_close, hb_interval_ms, hb_miss_count) with the trial count,
  - failures by heartbeat timeout budget hb_interval_ms x hb_miss_count,
  - for PrematureFailure: how many had every heartbeat answered (hb_replies == hb_sent).

Usage:  python analysis/e3_failures.py [--raw DIR] [--out DIR] [--run DIR]
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import load
import pandas as pd

KEYS = ["rsu_b_background_rate", "detect_on_close", "hb_interval_ms", "hb_miss_count"]


def breakdown(df: pd.DataFrame) -> dict[str, Any]:
    ok = df["success"].astype(bool)
    failed = df[~ok]
    n, nf = len(df), int((~ok).sum())
    per_cfg = (
        df.assign(failed=~ok)
        .groupby(KEYS)["failed"]
        .agg(trials="size", failed="sum")
        .reset_index()
    )
    budget = (
        df.assign(failed=~ok, budget_ms=df["hb_interval_ms"] * df["hb_miss_count"])
        .groupby("budget_ms")["failed"]
        .agg(trials="size", failed="sum")
        .reset_index()
    )
    prem = failed[failed["error"] == "PrematureFailure"]
    return {
        "trials": n,
        "ok": n - nf,
        "failed": nf,
        "failed_pct": round(100.0 * nf / n, 2) if n else None,
        "by_error": failed["error"].value_counts().to_dict(),
        "by_config": per_cfg.to_dict(orient="records"),
        "by_hb_budget_ms": budget.to_dict(orient="records"),
        "premature_all_heartbeats_answered": int((prem["hb_replies"] == prem["hb_sent"]).sum()),
        "premature_some_heartbeat_unanswered": int((prem["hb_replies"] < prem["hb_sent"]).sum()),
        "detect_cause_recorded_for_failures": bool(
            "detect_cause" in failed and failed["detect_cause"].fillna("").astype(str).ne("").any()
        ),
        "failed_trials": failed[
            ["trial", *KEYS, "kill_delay_ms", "error", "hb_sent", "hb_replies"]
        ].to_dict(orient="records"),
    }


def main(argv: list[str] | None = None) -> dict[str, Any]:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    load.add_common_args(ap)
    args = ap.parse_args(argv)
    runs = load.discover(Path(args.raw), experiments=["failover"])
    sel = load.select(runs, "failover", "pi", args.run) or load.select(
        runs, "failover", None, args.run
    )
    if not sel:
        raise SystemExit("ERROR: no kept failover run")
    run = max(sel, key=lambda r: r.stamp)
    res = {"input": run.rel, "commit": run.commit, **breakdown(load.read_failover(run))}
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "E3_failures.json").write_text(json.dumps(res, indent=1, default=str))
    print(f"input: {run.rel} (commit {str(run.commit)[:10]})")
    print(f"trials {res['trials']}  ok {res['ok']}  failed {res['failed']} ({res['failed_pct']} %)")
    print("by error:", res["by_error"])
    print("by heartbeat budget (interval x miss, ms):")
    for r in res["by_hb_budget_ms"]:
        print(f"  {r['budget_ms']:>5} ms: {int(r['failed'])}/{int(r['trials'])}")
    print("by configuration (load/s, close, interval ms, miss): failed/trials")
    for r in res["by_config"]:
        if r["failed"]:
            print(f"  {r['rsu_b_background_rate']:g}, {r['detect_on_close']}, "
                  f"{r['hb_interval_ms']}, {r['hb_miss_count']}: "
                  f"{int(r['failed'])}/{int(r['trials'])}")  # fmt: skip
    print("PrematureFailure with all heartbeats answered:",
          res["premature_all_heartbeats_answered"], "| with some unanswered:",
          res["premature_some_heartbeat_unanswered"])  # fmt: skip
    print("detect_cause recorded for failures:", res["detect_cause_recorded_for_failures"])
    return res


if __name__ == "__main__":
    main()

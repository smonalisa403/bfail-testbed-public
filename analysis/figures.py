"""Vector PDF figures for the testbed section (docs/METHODOLOGY.md, "Analysis outputs").

Writes ``results/summary/``:
  F1_failover_breakdown.pdf   E3 stacked bar per config: detect / discover / connect / handshake
  F2_handshake_cdf.pdf        E2 CDF of the handshake total (Step-1 → SK'), one curve per host
  F3_storm.pdf                E4a time to last SK' and per-vehicle latency vs N (median, p5–p95)
  F4_throughput.pdf           E4c authentications/s vs workers (mean ± sd; hollow = not saturated)
  F6_load_latency.pdf         E4d probe median and p95 vs offered background load (log x)
  F5_lookup_scale.pdf         E4b lookup latency vs store size (log x, log y; median, p5–p95)

Single IEEE column (3.5 in), fonts embedded as TrueType (pdf.fonttype 42). Colours are a fixed
colour-blind-safe categorical palette in fixed slot order; stacked segments also carry hatching so
identity never depends on colour alone (print / colour-vision deficiency). Provenance (git HEAD and
input run folders) is written into each PDF's metadata (Subject, Keywords); a DRY RUN watermark is
drawn when any input is not a ``full``-profile run. Every plotted point is measured.

Usage:  python analysis/figures.py [--raw DIR] [--out DIR] [--run DIR ...]
"""

from __future__ import annotations

import argparse
from pathlib import Path

import load
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from matplotlib.transforms import ScaledTranslation  # noqa: E402
from stats import summarize  # noqa: E402

# dataviz reference palette, categorical slots 1-5 (light mode), fixed order
SLOT = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4"]
INK, INK2, GRID = "#1f1f1e", "#5c5b55", "#e4e3de"
HATCH = ["", "////", "....", "xxxx", "\\\\\\\\"]
WIDTH_IN = 3.5

plt.rcParams.update(
    {
        "font.size": 7,
        "axes.titlesize": 7,
        "axes.labelsize": 7,
        "xtick.labelsize": 6.5,
        "ytick.labelsize": 6.5,
        "legend.fontsize": 6.5,
        "pdf.fonttype": 42,
        "axes.edgecolor": INK2,
        "axes.labelcolor": INK,
        "xtick.color": INK2,
        "ytick.color": INK2,
        "text.color": INK,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.grid": True,
        "grid.color": GRID,
        "grid.linewidth": 0.5,
        "axes.axisbelow": True,
        "legend.frameon": False,
        "hatch.linewidth": 0.4,
        "hatch.color": "#ffffff",
        "lines.linewidth": 1.2,
    }
)


def _save(fig: plt.Figure, out: Path, name: str, used: list[load.Run], title: str) -> Path:
    prov = load.provenance(used, "analysis/figures.py")
    if load.is_dry_run(used):
        fig.canvas.draw()  # place the banner under the lowest x-axis label, whatever the layout
        labelled = [a for a in fig.axes if a.get_xlabel()]
        y_px = min(a.xaxis.label.get_window_extent().y0 for a in labelled or fig.axes)
        y = fig.transFigure.inverted().transform((0, y_px))[1]
        below = fig.transFigure + ScaledTranslation(0, -3 / 72, fig.dpi_scale_trans)
        fig.text(0.5, y, "DRY RUN — not paper numbers", ha="center", va="top",
                 fontsize=6, color="#c0392b", transform=below)  # fmt: skip
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{name}.pdf"
    fig.savefig(
        path,
        bbox_inches="tight",
        metadata={
            "Title": title,
            "Subject": " | ".join(prov),
            "Keywords": ", ".join(r.rel for r in used),
            "Creator": "bfail-testbed analysis/figures.py",
            "CreationDate": None,  # no timestamp: same inputs -> byte-identical PDF
        },
    )
    plt.close(fig)
    print(f"  {path.relative_to(load.REPO) if path.is_relative_to(load.REPO) else path}")
    return path


# --- F1 failover breakdown ---------------------------------------------------------------------


def f1_failover(run: load.Run, out: Path) -> Path | None:
    """Stacked component medians per configuration; one panel per D14 condition (RSU-B load)."""
    df = load.read_failover(run)
    df = df[df["success"]]
    if df.empty:
        return None
    parts = [("t_detect", "detect"), ("t_discover", "discover")]
    if df["t_login_b"].fillna(0).gt(0).any():
        parts.append(("t_login_b", "login"))
    parts += [("t_connect_b", "connect"), ("t_handshake_b", "handshake")]
    keys = ["detect_on_close", "hb_interval_ms", "hb_miss_count"]
    rates = sorted(df["rsu_b_background_rate"].unique())
    bg = load.read_bgload(run)
    n_cfg = df.groupby(keys).ngroups
    fig, axes = plt.subplots(
        len(rates),
        1,
        sharex=True,
        squeeze=False,
        figsize=(WIDTH_IN, len(rates) * (0.22 * n_cfg + 0.45) + 0.6),
    )
    xmax = 0.0
    for pi, rate in enumerate(rates):
        ax = axes[pi][0]
        sub = df[df["rsu_b_background_rate"] == rate]
        labels, med = [], []
        for (doc, hb, miss), g in sub.groupby(keys, sort=True):
            labels.append(f"{'close' if doc else 'silent'}  {hb} ms × {miss}")
            med.append([float(np.median(g[c])) / 1e6 for c, _ in parts])
        m = np.array(med)
        y = np.arange(len(labels))[::-1]
        left = np.zeros(len(labels))
        for i, (_c, name) in enumerate(parts):
            ax.barh(
                y,
                m[:, i],
                left=left,
                height=0.62,
                color=SLOT[i],
                hatch=HATCH[i],
                edgecolor="white",
                linewidth=0.6,
                label=name,
            )
            left += m[:, i]
        for yi, tot in zip(y, left):
            ax.text(tot, yi, f" {tot:.4g}", va="center", fontsize=6, color=INK2)
        xmax = max(xmax, float(left.max()))
        ax.set_yticks(y, labels)
        ax.grid(axis="y", visible=False)
        ax.set_title(load.achieved_label(rate, bg), loc="left", fontsize=7, color=INK)
    axes[-1][0].set_xlabel("Time from RSU-A kill (ms), component medians")
    axes[-1][0].set_xlim(0, xmax * 1.15)
    axes[0][0].legend(
        ncol=len(parts),
        loc="lower center",
        bbox_to_anchor=(0.45, 1.12),
        handlelength=1.2,
        columnspacing=0.9,
    )
    return _save(fig, out, "F1_failover_breakdown", [run], "Failover time breakdown (E3)")


# --- F2 handshake CDF --------------------------------------------------------------------------


def f2_cdf(runs: list[load.Run], out: Path) -> Path | None:
    """CDF of the handshake total, one curve per D14 condition (and per vehicle host)."""
    data = []
    for r in runs:
        hs, _ = load.read_handshake(r)
        for g in sorted(hs["gap_ms"].unique()) if not hs.empty else []:
            x = np.sort(hs.loc[hs["gap_ms"] == g, "t_total"].to_numpy() / 1e3)
            data.append((r, g, x))
    if not data:
        return None
    multi_host = len({r.role for r, _, _ in data}) > 1
    fig, ax = plt.subplots(figsize=(WIDTH_IN, 2.1))
    gaps = sorted({g for _, g, _ in data})
    for r, g, x in data:
        p = np.arange(1, len(x) + 1) / len(x)
        lab = load.gap_label(g) + (f", vehicle on {r.role}" if multi_host else "")
        ls = "--" if multi_host and r.role == "laptop" else "-"
        ax.step(x, p, where="post", color=SLOT[gaps.index(g)], linestyle=ls, label=lab)
    if len(data) > 1:
        ax.legend(loc="lower right")
    ax.set_xlabel(r"Handshake total, Step-1 $\to$ SK$'$ ($\mu$s)")
    ax.set_ylabel("Cumulative fraction")
    ax.set_ylim(0, 1.02)
    used = list({id(r): r for r, _, _ in data}.values())
    return _save(fig, out, "F2_handshake_cdf", used, "Handshake latency CDF (E2)")


# --- F3 storm ----------------------------------------------------------------------------------


def _pct_errs(med: list[float], lo: list[float], hi: list[float]) -> np.ndarray:
    return np.array([np.subtract(med, lo), np.subtract(hi, med)])


def f3_storm(run: load.Run, out: Path) -> Path | None:
    d = load.read_storm(run)
    tr, ve = d["storm_trials"], d["storm_vehicles"]
    if tr.empty:
        return None
    ns = sorted(tr["n"].unique())
    series = {"time to last SK$'$ (per trial)": [], "per-vehicle latency": []}
    for n in ns:
        s1 = summarize(tr.loc[(tr["n"] == n) & (tr["all_ok"] == 1), "time_to_last_sk"] / 1e6)
        v = ve[(ve["n"] == n) & (ve["outcome"] == "ok")]
        s2 = summarize(v["t_conn_lat"] / 1e6)
        series["time to last SK$'$ (per trial)"].append(s1)
        series["per-vehicle latency"].append(s2)
    fig, ax = plt.subplots(figsize=(WIDTH_IN, 2.1))
    marks = ["o", "s"]
    for i, (name, ss) in enumerate(series.items()):
        med = [s["median"] for s in ss]
        err = _pct_errs(med, [s["p5"] for s in ss], [s["p95"] for s in ss])
        ax.errorbar(ns, med, yerr=err, color=SLOT[i], marker=marks[i], markersize=4, capsize=2,
                    elinewidth=0.8, label=name)  # fmt: skip
    ax.set_xlabel("Vehicles failing over at once, $N$")
    ax.set_ylabel("Time (ms), median and p5–p95")
    ax.set_xticks(ns)
    ax.set_ylim(bottom=0)
    ax.legend(loc="upper left")
    return _save(fig, out, "F3_storm", [run], "Failover storm (E4a)")


# --- F4 throughput -----------------------------------------------------------------------------


def f4_throughput(run: load.Run, out: Path) -> Path | None:
    df = load.read_throughput(run)
    if df.empty:
        return None
    ws, mean, sd, sat = [], [], [], []
    for w, g in df.groupby("workers"):
        s = summarize(g["auth_per_s"].to_numpy())
        ws.append(int(w))
        mean.append(s["mean"])
        sd.append(0.0 if np.isnan(s["sd"]) else s["sd"])
        sat.append(bool(g["saturated"].astype(int).all()))
    fig, ax = plt.subplots(figsize=(WIDTH_IN, 2.1))
    ax.plot(ws, mean, color=SLOT[0], zorder=2)
    ax.errorbar(ws, mean, yerr=sd, fmt="none", ecolor=SLOT[0], elinewidth=0.8, capsize=2)
    for w, m_, s_ in zip(ws, mean, sat):
        ax.plot(
            w,
            m_,
            marker="o",
            markersize=4.5,
            color=SLOT[0],
            markerfacecolor=SLOT[0] if s_ else "white",
            markeredgewidth=1.0,
            zorder=3,
        )
    ax.set_xlabel("RSU worker processes")
    ax.set_ylabel("Authentications per second")
    ax.set_xticks(ws)
    ax.set_ylim(bottom=0)
    if not all(sat):
        ax.text(0.02, 0.96, "hollow marker: RSU workers not saturated", transform=ax.transAxes,
                va="top", fontsize=6, color=INK2)  # fmt: skip
    return _save(fig, out, "F4_throughput", [run], "RSU throughput vs workers (E4c)")


# --- F5 lookup vs store size -------------------------------------------------------------------


def f5_lookup(run: load.Run, out: Path) -> Path | None:
    df = load.read_store_scale(run)
    if df.empty:
        return None
    df = df[df["primitive"] == "T_lookup_rand"]
    fig, ax = plt.subplots(figsize=(WIDTH_IN, 2.1))
    marks = {"dict": "o", "sqlite": "s"}
    for i, (backend, g) in enumerate(df.groupby("backend")):
        sizes = sorted(g["size"].unique())
        ss = [summarize(g.loc[g["size"] == n, "ns"].to_numpy() / 1e3) for n in sizes]
        med = [s["median"] for s in ss]
        err = _pct_errs(med, [s["p5"] for s in ss], [s["p95"] for s in ss])
        ax.errorbar(sizes, med, yerr=err, color=SLOT[i], marker=marks.get(backend, "o"),
                    markersize=4, capsize=2, elinewidth=0.8, label=f"{backend} store")  # fmt: skip
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("Registered vehicles in the store (log scale)")
    ax.set_ylabel(r"Lookup, random ID ($\mu$s, log)")
    ax.legend(loc="center right")
    ax.grid(which="minor", visible=False)
    return _save(fig, out, "F5_lookup_scale", [run], "Lookup latency vs store size (E4b)")


# --- F6 load vs latency (E4d) -----------------------------------------------------------------


def f6_load_latency(run: load.Run, e2: load.Run | None, out: Path) -> Path | None:
    """Probe t_total median and p95 vs offered background load (log x). 0/s cannot sit on a log
    axis, so the no-load values are drawn as horizontal reference lines; E2 warm median likewise."""
    summ, pr = load.read_load_latency(run)
    if pr.empty:
        return None
    ok = pr[pr["ok"] == 1]
    stats = {
        float(r): summarize(g["t_total"].to_numpy() / 1e3) for r, g in ok.groupby("offered_rate")
    }
    xs = sorted(r for r in stats if r > 0)
    fig, ax = plt.subplots(figsize=(WIDTH_IN, 2.3))
    used = [run]
    if xs:
        ax.plot(
            xs,
            [stats[x]["median"] for x in xs],
            color=SLOT[0],
            marker="o",
            markersize=4,
            label="probe median",
        )
        ax.plot(
            xs,
            [stats[x]["p95"] for x in xs],
            color=SLOT[1],
            marker="s",
            markersize=4,
            label="probe p95",
        )
        ax.set_xscale("log")
        ax.set_xticks(xs, [f"{x:g}" for x in xs])
        ax.minorticks_off()
    if 0.0 in stats:
        ax.axhline(
            stats[0.0]["median"],
            color=SLOT[0],
            linestyle="--",
            linewidth=0.9,
            label="median at 0/s",
        )
        ax.axhline(
            stats[0.0]["p95"], color=SLOT[1], linestyle="--", linewidth=0.9, label="p95 at 0/s"
        )
    if e2 is not None:
        hs, _ = load.read_handshake(e2)
        warm = hs[hs["gap_ms"] == 0] if not hs.empty else hs
        if not warm.empty:
            ax.axhline(
                float(np.median(warm["t_total"])) / 1e3,
                color=INK2,
                linestyle=":",
                linewidth=1.0,
                label="E2 warm median",
            )
            used.append(e2)
    ax.set_xlabel("Offered background load on the RSU (auth/s, log scale)")
    ax.set_ylabel(r"Probe handshake total ($\mu$s)")
    ax.set_ylim(bottom=0)
    ax.legend(loc="best", ncol=2)
    return _save(fig, out, "F6_load_latency", used, "Probe latency vs background load (E4d)")


# --- main --------------------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> list[Path]:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    load.add_common_args(ap)
    args = ap.parse_args(argv)
    out = Path(args.out)
    runs = load.discover(Path(args.raw))

    def newest(exp: str) -> load.Run | None:
        xs = load.select(runs, exp, None, args.run)
        return max(xs, key=lambda r: r.stamp) if xs else None

    print("wrote:")
    written: list[Path | None] = []
    fo = newest("failover")
    written.append(f1_failover(fo, out) if fo else None)
    written.append(f2_cdf(load.select(runs, "handshake", None, args.run), out))
    for exp, fn in (("storm", f3_storm), ("throughput", f4_throughput),
                    ("store_scale", f5_lookup)):  # fmt: skip
        r = newest(exp)
        written.append(fn(r, out) if r else None)
    ll = newest("load_latency")
    if ll is not None:
        hs_runs = load.select(runs, "handshake", None, args.run)
        e2 = next((h for h in hs_runs if h.host == ll.host), None)
        written.append(f6_load_latency(ll, e2, out))
    return [p for p in written if p is not None]


if __name__ == "__main__":
    if not main():
        raise SystemExit("ERROR: no figure was generated (no kept run under --raw)")

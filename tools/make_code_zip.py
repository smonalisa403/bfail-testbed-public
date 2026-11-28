"""Pack the code for the USB stick (Mac -> Pi), so both hosts run the same commit (D16).

The zip contains exactly: every git-tracked file, the ``.git`` folder (so the Pi records the commit
hash in meta.json and the RSU-host agent can compare commits), and ``config/testbed.yaml`` (the
git-ignored Phase 2 config, identical on both hosts — the agent compares its SHA-256).
It NEVER contains ``state/`` (RSU private keys, credential store), ``results/`` or ``.venv/``;
this is checked after writing. Vehicle credentials travel separately (python -m net.cred_export).
Refuses if the working tree has uncommitted changes (commit first, so the commit hash means the
same code on both hosts).

Usage (Mac):  python tools/make_code_zip.py /Volumes/USB/bfail-code.zip
On the Pi:    unzip -q bfail-code.zip -d ~/bfail-testbed    (keeps file modes)
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
FORBIDDEN = ("state/", "results/", ".venv/")


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(REPO), *args], capture_output=True, text=True,
                          check=True).stdout  # fmt: skip


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("out", help="zip file on the USB stick")
    ap.add_argument("--allow-dirty", action="store_true", help="rehearsal only")
    args = ap.parse_args(argv)
    if git("status", "--porcelain").strip() and not args.allow_dirty:
        raise SystemExit("uncommitted changes: commit first so both hosts run the same commit")
    cfg = REPO / "config" / "testbed.yaml"
    if not cfg.exists():
        raise SystemExit("config/testbed.yaml missing (cp config/testbed.example.yaml ...)")
    files = [REPO / f for f in git("ls-files", "-z").split("\0") if f]
    files += [p for p in (REPO / ".git").rglob("*") if p.is_file()]
    files.append(cfg)
    out = Path(args.out)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for p in files:
            if p.exists():
                z.write(p, p.relative_to(REPO).as_posix())
    with zipfile.ZipFile(out) as z:
        bad = [n for n in z.namelist() if n.startswith(FORBIDDEN)]
    if bad:
        out.unlink()
        raise SystemExit(f"refused: {bad[:5]} would leave the Mac")
    print(f"wrote {out} ({len(files)} files) at commit {git('rev-parse', 'HEAD').strip()[:10]}; "
          "no state/, results/ or .venv/ inside (checked)")  # fmt: skip


if __name__ == "__main__":
    sys.exit(main())

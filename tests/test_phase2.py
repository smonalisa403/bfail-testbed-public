"""Phase 2 readiness: persistent load connections (D15), credential export/import, clock check
parsers, RSU-host agent control protocol (D16), E5 energy analysis."""

from __future__ import annotations

import asyncio
import json
import struct
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[1]
for sub in ("bench", "analysis"):
    p = str(REPO / sub)
    if p not in sys.path:
        sys.path.insert(0, p)

import socketserver  # noqa: E402

import clockcheck  # noqa: E402
import energy  # noqa: E402  (analysis/energy.py)
import rsu_agent  # noqa: E402

from bfail.config import EXAMPLE_CONFIG, Config, load_config  # noqa: E402
from net.beacon import get_rsu  # noqa: E402
from net.cred_export import beacon_fingerprint, check_no_rsu_secrets, export  # noqa: E402
from net.cred_import import import_creds  # noqa: E402
from net.persistent import ConnPool  # noqa: E402
from net.ra_setup import setup  # noqa: E402
from net.rsu_server import RSUServer  # noqa: E402
from net.vehicle_client import VehicleClient  # noqa: E402

HOST = "127.0.0.1"


@pytest.fixture(scope="module")
def state_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    d = tmp_path_factory.mktemp("state")
    setup(d, k=4)
    return d


@pytest.fixture(scope="module")
def cfg() -> Config:
    return load_config(EXAMPLE_CONFIG)


# --- D15 persistent connections -------------------------------------------------------------------


def test_several_handshakes_per_connection(cfg: Config, state_dir: Path) -> None:
    sks: list[bytes] = []

    async def run() -> tuple[RSUServer, list[tuple[bytes, dict[str, Any]]], ConnPool]:
        server = RSUServer(cfg, "A", state_dir, sk_hook=lambda i, sk: sks.append(sk))
        await server.start(HOST, 0)
        pool = ConnPool(HOST, server.port, per_conn=3)
        beacon = get_rsu(cfg, "A", state_dir)
        out = []
        try:
            for v in (1, 2, 3, 1, 2):  # different vehicles share the load connection
                c = VehicleClient(cfg, v, state_dir)
                c.login()
                conn = await pool.acquire()
                out.append(await c.handshake_on(conn.reader, conn.writer, "A", beacon))
                await pool.release(conn, True)
            await pool.close_all()
            await asyncio.sleep(0.05)  # server sees EOF
        finally:
            await server.close()
        return server, out, pool

    server, out, pool = asyncio.run(run())
    assert [sk for sk, _ in out] == sks  # SK' == SK for every handshake on the shared connection
    assert all(rec["t_connect"] == 0 for _, rec in out)
    assert pool.opened == 2  # 3 handshakes, then a new connection for the last 2
    rows = [(r["conn"], r["conn_seq"], r["outcome"]) for r in server.records]
    assert rows == [(0, 0, "ok"), (0, 1, "ok"), (0, 2, "ok"), (1, 0, "ok"), (1, 1, "ok")]
    assert server.connections == 2


def test_fresh_connection_handshake_still_reports_connect(cfg: Config, state_dir: Path) -> None:
    async def run() -> dict[str, Any]:
        server = RSUServer(cfg, "A", state_dir)
        await server.start(HOST, 0)
        c = VehicleClient(cfg, 0, state_dir)
        c.login()
        try:
            _sk, rec = await c.handshake("A", HOST, server.port)
        finally:
            await server.close()
        return rec

    assert asyncio.run(run())["t_connect"] > 0


# --- credentials ----------------------------------------------------------------------------------


def test_cred_export_import_roundtrip(state_dir: Path, tmp_path: Path) -> None:
    doc = export(state_dir, 3)
    f = tmp_path / "creds.json"
    f.write_text(json.dumps(doc))
    text = f.read_text()
    keys_mac = json.loads((state_dir / "keys.json").read_text())
    for r in keys_mac["rsus"].values():
        assert r["pr_r"] not in text  # no RSU private key on the stick
    assert keys_mac["pu_ra"] not in text
    pi = tmp_path / "pi_state"
    res = import_creds(f, pi)
    assert res["vehicles"] == 3
    keys_pi = json.loads((pi / "keys.json").read_text())
    assert "rsus" not in keys_pi and "pu_ra" not in keys_pi
    assert not (pi / "store.sqlite").exists()
    assert beacon_fingerprint(pi) == beacon_fingerprint(state_dir)
    assert (pi / "keys.json").stat().st_mode & 0o777 == 0o600
    # the Pi can log in with every imported vehicle; same identities as on the Mac
    for i in range(3):
        assert VehicleClient(load_config(EXAMPLE_CONFIG), i, pi).id_v.hex() == (
            keys_mac["vehicles"][i]["id_v"]
        )
    with pytest.raises(SystemExit):
        import_creds(f, pi)  # exists, no --force
    import_creds(f, pi, force=True)


def test_cred_import_rejects_tampering_and_rsu_material(state_dir: Path, tmp_path: Path) -> None:
    doc = export(state_dir, 2)
    doc["payload"]["vehicles"][0]["pin"] = "0000" if doc["payload"]["vehicles"][0]["pin"] != (
        "0000") else "1111"  # fmt: skip
    f = tmp_path / "bad.json"
    f.write_text(json.dumps(doc))
    with pytest.raises(SystemExit, match="SHA-256"):
        import_creds(f, tmp_path / "s1")
    with pytest.raises(ValueError):
        check_no_rsu_secrets({"vehicles": [{"obu": {}, "pr_r": "00"}]})
    with pytest.raises(ValueError):
        check_no_rsu_secrets({"rsus": {}})
    check_no_rsu_secrets({"beacon": {"rsus": {"A": {"id": "RSU-A", "pu_r": "02"}}}})


# --- clock check ----------------------------------------------------------------------------------


def test_chronyc_and_timedatectl_parsers() -> None:
    txt = (
        "Reference ID    : C0A80101 (router)\n"
        "Stratum         : 3\n"
        "System time     : 0.000250000 seconds fast of NTP time\n"
        "Leap status     : Normal\n"
    )
    r = clockcheck.parse_chronyc_tracking(txt)
    assert r["synchronized"] is True and r["offset_ms"] == pytest.approx(-0.25)
    r = clockcheck.parse_chronyc_tracking(txt.replace("Normal", "Not synchronised"))
    assert r["synchronized"] is False
    assert clockcheck.parse_timedatectl("yes\n")["synchronized"] is True
    assert clockcheck.parse_timedatectl("no")["synchronized"] is False


def test_sntp_reply_offset() -> None:
    t1 = 1_800_000_000_000_000_000
    server_ahead = 50_000_000  # 50 ms
    one_way = 2_000_000
    t2 = t1 + one_way + server_ahead
    t3 = t2 + 100_000
    t4 = t3 - server_ahead + one_way
    pkt = bytearray(48)
    pkt[1] = 2
    pkt[32:40] = clockcheck._to_ntp(t2)
    pkt[40:48] = clockcheck._to_ntp(t3)
    r = clockcheck.parse_sntp_reply(bytes(pkt), t1, t4)
    assert r["offset_ms"] == pytest.approx(50.0, abs=0.001)
    assert r["delay_ms"] == pytest.approx(4.0, abs=0.001)
    pkt[1] = 0
    with pytest.raises(ValueError):
        clockcheck.parse_sntp_reply(bytes(pkt), t1, t4)
    assert struct.calcsize("!II") == 8


def test_clock_check_refuses_when_required(tmp_path: Path) -> None:
    cfg = Config({"clock": {"require_sync": True, "ntp_server": ""}}, tmp_path / "c.yaml", "0")
    with pytest.raises(SystemExit, match="NOT SYNCHRONISED"):
        clockcheck.require(cfg)
    cfg = Config({"clock": {"require_sync": False, "ntp_server": ""}}, tmp_path / "c.yaml", "0")
    assert clockcheck.require(cfg)["synchronized"] is False  # recorded, not refused


# --- RSU-host agent -------------------------------------------------------------------------------


def _agent_server(cfg: Config, state: Path, root: Path) -> tuple[Any, rsu_agent.Agent]:
    ag = rsu_agent.Agent(cfg, state, root)
    srv = socketserver.TCPServer((HOST, 0), rsu_agent.make_handler(ag, set()))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, ag


def _call(f: Any, **req: Any) -> dict[str, Any]:
    f.write((json.dumps(req) + "\n").encode())
    f.flush()
    return json.loads(f.readline())


def test_agent_hello_mismatch_marks_and_roles(state_dir: Path, tmp_path: Path) -> None:
    import socket

    cfg = Config({"clock": {"require_sync": False, "ntp_server": ""}}, tmp_path / "c.yaml", "abc")
    srv, ag = _agent_server(cfg, state_dir, tmp_path / "raw")
    try:
        s = socket.create_connection(srv.server_address)
        f = s.makefile("rwb")
        rep = _call(f, cmd="hello", config_sha256="other", commit=None, beacon_fp="x")
        assert not rep["ok"] and "config_sha256" in rep["error"] and "beacon_fp" in rep["error"]
        assert not _call(f, cmd="mark", name="x")["ok"]  # no run yet
        rep = _call(f, cmd="begin", exp="handshake", run_id="20260101T000000Z")
        assert rep["ok"], rep
        d = Path(rep["dir"])
        assert d.parts[-2:] == ("handshake_rsu", "20260101T000000Z")
        assert not _call(f, cmd="begin", exp="x", run_id="y")["ok"]  # one run at a time
        assert not _call(f, cmd="start", role="shell", cmd2="rm -rf /")["ok"]
        assert not _call(f, cmd="begin", exp="../../etc", run_id="a")["ok"]
        m = _call(f, cmd="mark", name="W1_run1", delay_ns=1000, duration_ns=5000)
        assert m["ok"] and m["hi_ns"] - m["lo_ns"] == 5000 and m["lo_ns"] - m["recv_ns"] == 1000
        assert _call(f, cmd="time")["t_ns"] > 0
        assert _call(f, cmd="end")["ok"]
        meta = json.loads((d / "meta.json").read_text())
        assert meta["aborted"] is False and json.loads((d / "marks.json").read_text())[0]["name"]
        f.close()  # the makefile holds the socket open; close both so the handler sees EOF
        s.close()
    finally:
        srv.shutdown()
        srv.server_close()


# --- E5 energy analysis ---------------------------------------------------------------------------


def test_energy_formula_and_meter_mapping(tmp_path: Path) -> None:
    # meter: 20 Hz, 2.0 W idle; phase "Th" 3.0 W for 10 s with 1000 ops; edges at other values
    t0 = 1_800_000_000.0
    rows = []
    for i in range(int(40 * 20)):
        t = t0 + i / 20
        p = 2.0 if t < t0 + 20 else (3.0 if t < t0 + 30 else 2.0)
        if abs(t - (t0 + 20)) < 0.5 or abs(t - (t0 + 30)) < 0.5:
            p = 9.0  # transition samples: removed by the 1 s trim
        rows.append((t, p))
    csv_p = tmp_path / "meter.csv"
    lines = ["time,V,mA"]
    for t, p in rows:
        iso = datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")
        lines.append(f"{iso},5.0,{p / 5.0 * 1000:.6f}")
    csv_p.write_text("\n".join(lines) + "\n")
    mapping = {"timestamp": "time", "timestamp_format": "%Y-%m-%d %H:%M:%S.%f", "timezone": "UTC",
               "voltage": "V", "current": "mA", "current_scale": 0.001}  # fmt: skip
    samples = energy.read_meter(csv_p, mapping)
    assert samples[0][0] == pytest.approx(t0, abs=1e-3)
    markers = {
        "trim_s": 1.0,
        "idle": {"start_unix": t0, "end_unix": t0 + 19.6},
        "phases": [
            {"name": "Th", "start_unix": t0 + 20, "end_unix": t0 + 30, "duration_s": 10.0,
             "ops": 1000},
            {"name": "radio_tx", "start_unix": t0 + 20, "end_unix": t0 + 30, "duration_s": 10.0,
             "ops": 100, "frame_bytes": 189},
        ],
    }  # fmt: skip
    res = energy.compute(markers, samples)
    assert res["idle"]["mean_w"] == pytest.approx(2.0)
    th = res["phases"][0]
    assert th["p_active_w"] == pytest.approx(3.0)
    assert th["energy_per_op_uj"] == pytest.approx((3.0 - 2.0) * 10.0 / 1000 * 1e6)
    radio = res["phases"][1]
    assert radio["energy_per_byte_uj"] == pytest.approx(1.0 * 10.0 / 100 / 189 * 1e6)
    assert not res["flags"]
    # naive timestamps in a +02:00 logger zone shift by 2 h
    s2 = energy.read_meter(csv_p, {**mapping, "timezone": "+02:00"})
    assert s2[0][0] == pytest.approx(t0 - 7200, abs=1e-3)

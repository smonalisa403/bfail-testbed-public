"""Real TCP handshakes over 127.0.0.1 (RSU server + vehicle client in one process).

Uses the CSPRNG-backed ``net.ra_setup.setup`` into a tmp folder and the example config with port 0.
SK is obtained from the server only through the TEST-ONLY ``sk_hook``.
"""

from __future__ import annotations

import asyncio
import secrets
import time
from pathlib import Path

import pytest

from bfail import messages, params, protocol
from bfail.config import EXAMPLE_CONFIG, Config, load_config
from bfail.errors import RemoteError
from bfail.store import DictStore, TimedStore
from net.beacon import get_rsu
from net.ra_setup import setup
from net.rsu_server import RSUServer
from net.vehicle_client import VehicleClient

HOST = "127.0.0.1"
N_HANDSHAKES = 20


@pytest.fixture(scope="module")
def state_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    d = tmp_path_factory.mktemp("state")
    setup(d, k=3)
    return d


@pytest.fixture(scope="module")
def cfg() -> Config:
    return load_config(EXAMPLE_CONFIG)


def test_20_handshakes_sk_match_and_frame_sizes(cfg: Config, state_dir: Path) -> None:
    server_sks: list[tuple[bytes, bytes]] = []

    async def run() -> tuple[RSUServer, list[tuple[bytes, dict]]]:
        server = RSUServer(cfg, "A", state_dir, sk_hook=lambda i, sk: server_sks.append((i, sk)))
        await server.start(HOST, 0)
        client = VehicleClient(cfg, 0, state_dir)
        assert client.login() > 0
        results = []
        try:
            for _ in range(N_HANDSHAKES):
                results.append(await client.handshake("A", HOST, server.port))
        finally:
            await server.close()
        return server, results

    server, results = asyncio.run(run())
    assert len(results) == len(server_sks) == N_HANDSHAKES
    client_id = VehicleClient(cfg, 0, state_dir).id_v
    for (sk_client, rec), (id_srv, sk_srv) in zip(results, server_sks):
        assert sk_client == sk_srv
        assert id_srv == client_id
        assert len(sk_client) == params.HASH_LEN
        assert rec["tx_bytes"] == messages.MSG1_FRAME_LEN == 189
        assert rec["rx_bytes"] == messages.MSG2_FRAME_LEN == 136
        for k in ("t_login", "t_step1", "t_rtt", "t_step5", "t_total"):
            assert rec[k] > 0, k
        assert rec["t_total"] >= rec["t_step1"] + rec["t_rtt"] + rec["t_step5"]
    assert len({sk for sk, _ in results}) == N_HANDSHAKES  # fresh session key every time

    assert len(server.records) == N_HANDSHAKES
    for r in server.records:
        assert r["outcome"] == "ok"
        assert r["rx_bytes"] == 189 and r["tx_bytes"] == 136
        for k in ("t_step2", "t_lookup", "t_step3", "t_step4"):
            assert r[k] > 0, k
        assert r["t_step2"] >= r["t_lookup"]


def test_sqlite_store_and_rsu_b(cfg: Config, state_dir: Path) -> None:
    got: list[bytes] = []

    async def run() -> bytes:
        server = RSUServer(
            cfg, "B", state_dir, store_kind="sqlite", sk_hook=lambda i, sk: got.append(sk)
        )
        await server.start(HOST, 0)
        client = VehicleClient(cfg, 2, state_dir)
        client.login()
        try:
            sk, _ = await client.handshake("B", HOST, server.port)
        finally:
            await server.close()
        return sk

    assert asyncio.run(run()) == got[0]


def test_unknown_vehicle_gets_error_frame(cfg: Config, state_dir: Path) -> None:
    async def run() -> None:
        server = RSUServer(cfg, "A", state_dir)
        server.store = TimedStore(DictStore())  # empty credential store
        await server.start(HOST, 0)
        client = VehicleClient(cfg, 0, state_dir)
        client.login()
        try:
            with pytest.raises(RemoteError) as ei:
                await client.handshake("A", HOST, server.port)
            assert ei.value.name == "UnknownVehicle"
        finally:
            await server.close()
        assert server.records[-1]["error"] == "UnknownVehicle"

    asyncio.run(run())


def test_wrong_rsu_key_rejected(cfg: Config, state_dir: Path) -> None:
    """Vehicle targets RSU-B's PU_R but connects to RSU-A → RSU-A cannot recover ID' → error."""

    async def run() -> None:
        server = RSUServer(cfg, "A", state_dir)
        await server.start(HOST, 0)
        client = VehicleClient(cfg, 0, state_dir)
        client.login()
        try:
            with pytest.raises(RemoteError) as ei:
                await client.handshake("B", HOST, server.port)
            assert ei.value.name == "UnknownVehicle"
        finally:
            await server.close()

    asyncio.run(run())


async def _send_twice(cfg: Config, state_dir: Path, replay_cache: bool) -> list[int]:
    """Send the same MSG1 frame twice on one connection; return the two reply types."""
    server = RSUServer(cfg, "A", state_dir, replay_cache=replay_cache)
    await server.start(HOST, 0)
    client = VehicleClient(cfg, 1, state_dir)
    client.login()
    assert client.session is not None
    pu_r = get_rsu(cfg, "A", state_dir).pu_r
    msg1, _ = protocol.vehicle_step1(
        client.session, pu_r, secrets.randbelow(params.q - 1) + 1, int(time.time())
    )
    frame = messages.frame(messages.MSG1, messages.encode_msg1(msg1))
    reader, writer = await asyncio.open_connection(HOST, server.port)
    types = []
    try:
        for _ in range(2):
            writer.write(frame)
            await writer.drain()
            t, body, _ = await messages.read_frame(reader)
            types.append(t)
            if t == messages.ERROR:
                assert messages.decode_error(body) == "ReplayDetected"
    finally:
        writer.close()
        await writer.wait_closed()
        await server.close()
    return types


def test_replay_cache_off_by_default_accepts_fresh_replay(cfg: Config, state_dir: Path) -> None:
    assert cfg.replay_cache is False
    assert asyncio.run(_send_twice(cfg, state_dir, replay_cache=False)) == [
        messages.MSG2,
        messages.MSG2,
    ]


def test_replay_cache_on_rejects_replay(cfg: Config, state_dir: Path) -> None:
    assert asyncio.run(_send_twice(cfg, state_dir, replay_cache=True)) == [
        messages.MSG2,
        messages.ERROR,
    ]


def test_heartbeat_echo_and_kill_gate(cfg: Config, state_dir: Path) -> None:
    """TESTBED ADDITIONS: HEARTBEAT echoed; CTRL_KILL without --allow-kill → ERROR, server lives."""

    async def run() -> None:
        server = RSUServer(cfg, "A", state_dir)  # allow_kill defaults to False
        await server.start(HOST, 0)
        reader, writer = await asyncio.open_connection(HOST, server.port)
        try:
            for _ in range(3):
                writer.write(bytes([messages.HEARTBEAT]))
                await writer.drain()
                assert await reader.readexactly(1) == bytes([messages.HEARTBEAT])
            writer.write(bytes([messages.CTRL_KILL]))
            await writer.drain()
            t, body, _ = await messages.read_frame(reader)
            assert t == messages.ERROR and messages.decode_error(body) == "KillNotAllowed"
            # still alive and serving handshakes
            client = VehicleClient(cfg, 0, state_dir)
            client.login()
            sk, _ = await client.handshake("A", HOST, server.port)
            assert len(sk) == params.HASH_LEN
        finally:
            writer.close()
            await writer.wait_closed()
            await server.close()
        assert server.hb_replies == 3
        assert all(r["outcome"] == "ok" for r in server.records)  # heartbeats not recorded

    asyncio.run(run())


def test_garbage_frame_gets_error(cfg: Config, state_dir: Path) -> None:
    async def run() -> str:
        server = RSUServer(cfg, "A", state_dir)
        await server.start(HOST, 0)
        reader, writer = await asyncio.open_connection(HOST, server.port)
        try:
            body = bytes(messages.MSG1_BODY_LEN)  # all-zero: invalid point prefix
            writer.write(messages.frame(messages.MSG1, body))
            await writer.drain()
            t, body, _ = await messages.read_frame(reader)
            assert t == messages.ERROR
            return messages.decode_error(body)
        finally:
            writer.close()
            await writer.wait_closed()
            await server.close()

    assert asyncio.run(run()) == "InvalidPoint"

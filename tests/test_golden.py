"""Golden vectors: the implementation must stay byte-identical (DECISIONS.md D13).

Replays tests/golden/handshake_vectors.json (generated from committed code by
tests/golden/make_vectors.py before the D13 implementation change). For each of the 20 seeded
handshakes it checks registration outputs, login output, MSG1/MSG2 wire bytes, SK, SK' and the
ordered list of EVERY SHA-256 input per phase. Any change in protocol math or in a hash input fails.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

GOLDEN = Path(__file__).resolve().parent / "golden"
if str(GOLDEN) not in sys.path:
    sys.path.insert(0, str(GOLDEN))

import make_vectors  # noqa: E402

DOC = json.loads((GOLDEN / "handshake_vectors.json").read_text())
VECTORS: list[dict[str, Any]] = DOC["vectors"]


def test_vector_file_shape() -> None:
    assert DOC["n"] == len(VECTORS) == 20
    assert DOC["src_modified_at_generation"] is False  # generated from committed src/


@pytest.mark.parametrize("vec", VECTORS, ids=[f"hs{v['i']:02d}" for v in VECTORS])
def test_golden_handshake(vec: dict[str, Any]) -> None:
    got = make_vectors.run_handshake(vec["inputs"])
    exp = vec["expected"]
    assert got["registration"] == exp["registration"]
    assert got["login"] == exp["login"]
    assert got["msg1"] == exp["msg1"]
    assert got["msg2"] == exp["msg2"]
    assert got["sk"] == exp["sk"] == exp["sk_p"] == got["sk_p"]
    assert got["x_wire"] == exp["x_wire"]
    assert got["hash_inputs"].keys() == exp["hash_inputs"].keys()
    for phase, inputs in exp["hash_inputs"].items():
        assert got["hash_inputs"][phase] == inputs, f"hash inputs differ in {phase}"

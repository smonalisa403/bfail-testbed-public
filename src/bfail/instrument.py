"""Optional operation counter for tests (internal correctness check only, never a paper output).

Inside ``with counting() as c:`` the functions ``hashing.H``, ``hashing.H_q``, ``ec.mul_fixed``,
``ec.mul_var`` and ``ec.add`` are temporarily replaced by counting wrappers. Outside the block the
original functions are in place, so benchmarks carry zero instrumentation overhead.

This works only if protocol code calls them via the module attribute (``hashing.H(...)``,
``ec.mul_var(...)``), never via ``from bfail.hashing import H``.
"""

from __future__ import annotations

import functools
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from types import ModuleType
from typing import Any

from . import ec, hashing


@dataclass
class OpCounts:
    """Counts of the operations the paper's cost analysis uses."""

    Th: int = 0
    Tecm_fixed: int = 0
    Tecm_var: int = 0
    Teca: int = 0

    @property
    def Tecm(self) -> int:  # noqa: N802 - name follows the paper
        return self.Tecm_fixed + self.Tecm_var

    def as_dict(self) -> dict[str, int]:
        return asdict(self)


_TARGETS: tuple[tuple[ModuleType, str, str], ...] = (
    (hashing, "H", "Th"),
    (hashing, "H_q", "Th"),
    (ec, "mul_fixed", "Tecm_fixed"),
    (ec, "mul_var", "Tecm_var"),
    (ec, "add", "Teca"),
)

_active = False


def _wrap(fn: Callable[..., Any], counts: OpCounts, field: str) -> Callable[..., Any]:
    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        setattr(counts, field, getattr(counts, field) + 1)
        return fn(*args, **kwargs)

    return wrapper


@contextmanager
def counting() -> Iterator[OpCounts]:
    """Count Th / Tecm_fixed / Tecm_var / Teca calls made inside the block. Not reentrant."""
    global _active
    if _active:
        raise RuntimeError("instrument.counting() is already active (no nesting)")
    counts = OpCounts()
    originals: list[tuple[ModuleType, str, Callable[..., Any]]] = []
    _active = True
    try:
        for module, name, field in _TARGETS:
            original = getattr(module, name)
            originals.append((module, name, original))
            setattr(module, name, _wrap(original, counts, field))
        yield counts
    finally:
        for module, name, original in reversed(originals):
            setattr(module, name, original)
        _active = False

"""Judge a line as parse.py reads it, then with what it runs apart, and keep the stricter (stdlib only; shared byte for byte by the guards)."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import TypeVar

Verdict = TypeVar("Verdict")
STATE = {"on": True, "met": False}  # whether readings add what runs apart; whether one left something out


@contextmanager
def reading(*, apart: bool) -> Iterator[None]:
    """Readings inside add what runs apart only if `apart`: a line rewritten to be read is not searched for it."""
    before = STATE["on"]
    STATE["on"] = apart and before
    try:
        yield
    finally:
        STATE["on"] = before


def _rank(verdict: object) -> int:
    """0 silent, 1 asks, 2 refuses: a guard's `(code, reason)` with code 3 asks; any other reason refuses."""
    if not verdict:
        return 0
    return 1 if isinstance(verdict, tuple) and verdict[0] != 1 else 2


def judged(check: Callable[[], Verdict], rank: Callable[[Verdict], int] = _rank) -> Verdict:
    """`check` reaches its verdict on the line's own commands exactly as it did without the added ones, state and all;
    then once more with them, from there. The stricter counts.
    """
    STATE["met"] = False
    with reading(apart=False):
        first = check()
    if rank(first) > 1 or not STATE["met"]:
        return first
    try:
        second = check()
    except Exception:
        if rank(first):
            return first  # an ask already reached is not lost to a fault
        raise
    return second if rank(second) > rank(first) else first

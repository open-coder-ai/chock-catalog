"""Judge a search linear by how its CPU time grows with the text, so that a slow machine passes."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Protocol

SHORT, LONG = 50_000, 200_000
GROWTH_LIMIT = 6.0  # four times the text: linear takes about 4 times as long, quadratic 16
CEILING_S = 5.0  # for LONG characters: linear and still far too slow
NOISE_S = 0.02  # below this for LONG characters the growth is noise
TRIES = 5


class Searcher(Protocol):
    def search(self, text: str, /) -> object: ...


def cpu_seconds(pattern: Searcher, text: str) -> float:
    start = time.process_time()
    pattern.search(text)
    return time.process_time() - start


def assert_linear(pattern: Searcher, make_text: Callable[[int], str]) -> None:
    """The best time of each length over up to `TRIES` tries; the first that passes ends it."""
    short_text, long_text = make_text(SHORT), make_text(LONG)
    short = long = float("inf")
    for _ in range(TRIES):
        short = min(short, cpu_seconds(pattern, short_text))
        long = min(long, cpu_seconds(pattern, long_text))
        if long < CEILING_S and (long < NOISE_S or long <= GROWTH_LIMIT * short):
            return
    assert long < CEILING_S, f"{long:.2f} s for {LONG} characters is over the ceiling of {CEILING_S} s"
    measured = f"{long:.3f} s for {LONG} characters against {short:.3f} s for {SHORT}"
    assert long <= GROWTH_LIMIT * short, f"over {GROWTH_LIMIT} times as long: {measured}"

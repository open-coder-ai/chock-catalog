"""Judge a search linear by how its CPU time grows with the text, so that a slow machine passes."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Protocol

SHORT, LONG = 50_000, 200_000
# The long text is timed against four searches of the short one, so that both timings last about as long:
# on a loaded machine one short search is lucky more often than one long search.
GROWTH_LIMIT = 1.5  # linear takes about as long as the four, quadratic 4 times as long
CEILING_S = 5.0  # for LONG characters: linear and still far too slow
NOISE_S = 0.02  # below this for LONG characters the growth is noise
TRIES = 5


class Searcher(Protocol):
    def search(self, text: str, /) -> object:
        """What a compiled pattern offers."""


def cpu_seconds(pattern: Searcher, text: str) -> float:
    start = time.process_time()
    pattern.search(text)
    return time.process_time() - start


def assert_linear(pattern: Searcher, make_text: Callable[[int], str]) -> None:
    """The best time of each side over up to `TRIES` tries; the first that passes ends it."""
    short_text, long_text = make_text(SHORT), make_text(LONG)
    four_short = long = float("inf")
    for _ in range(TRIES):
        before = cpu_seconds(pattern, short_text) + cpu_seconds(pattern, short_text)
        long = min(long, cpu_seconds(pattern, long_text))
        after = cpu_seconds(pattern, short_text) + cpu_seconds(pattern, short_text)
        four_short = min(four_short, before + after)
        if long < CEILING_S and (long < NOISE_S or long <= GROWTH_LIMIT * four_short):
            return
    assert long < CEILING_S, f"{long:.2f} s for {LONG} characters is over the ceiling of {CEILING_S} s"
    measured = f"{long:.3f} s for {LONG} characters against {four_short:.3f} s for four of {SHORT}"
    assert long <= GROWTH_LIMIT * four_short, f"over {GROWTH_LIMIT} times as long: {measured}"

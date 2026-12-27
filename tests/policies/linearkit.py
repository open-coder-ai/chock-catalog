"""Judge a search linear by how its CPU time grows with the text, so that a slow machine passes."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import NamedTuple, Protocol

SHORT, LONG = 50_000, 200_000
# The long text is timed against four searches of the short one, so that both timings last about as long:
# on a loaded machine one short search is lucky more often than one long search.
GROWTH_LIMIT = 1.5  # linear takes about as long as the four, quadratic 4 times as long
CEILING_S = 5.0  # for LONG characters: linear and still far too slow
NOISE_S = 0.02  # below this for LONG characters the growth is noise
TRIES = 5
CHILD_CEILING_S = 10.0  # the same ceiling for a child process, its start-up included
CHILD_NOISE_S = 0.05  # a child's CPU time is counted in clock ticks of 0.01 s


class Searcher(Protocol):
    def search(self, text: str, /) -> object:
        """What a compiled pattern offers."""


class Bounds(NamedTuple):
    ceiling_s: float
    noise_s: float
    long: str  # what the long side is, for the message
    short: str


def cpu_seconds(pattern: Searcher, text: str) -> float:
    start = time.process_time()
    pattern.search(text)
    return time.process_time() - start


def assert_growth(
    time_short: Callable[[], float],
    time_long: Callable[[], float],
    bounds: Bounds,
    time_start: Callable[[], float] = lambda: 0.0,
) -> None:
    """The best time of each side over up to `TRIES` tries; the first that passes ends it.

    `time_start` is what every run costs whatever its text: it is taken off both sides, once for the long run
    and four times for the four short ones, or it would hide growth.
    """
    start = four_short = long = float("inf")
    for _ in range(TRIES):
        start = min(start, time_start())
        before = time_short() + time_short()
        long = min(long, time_long())
        after = time_short() + time_short()
        four_short = min(four_short, before + after)
        grown, four = long - start, four_short - 4 * start
        if long < bounds.ceiling_s and (grown < bounds.noise_s or grown <= GROWTH_LIMIT * four):
            return
    assert long < bounds.ceiling_s, f"{long:.2f} s for {bounds.long} is over the ceiling of {bounds.ceiling_s} s"
    grown, four = long - start, four_short - 4 * start
    measured = f"{grown:.3f} s for {bounds.long} against {four:.3f} s for four of {bounds.short}"
    assert grown <= GROWTH_LIMIT * four, f"over {GROWTH_LIMIT} times as long: {measured}"


def assert_linear(pattern: Searcher, make_text: Callable[[int], str]) -> None:
    short_text, long_text = make_text(SHORT), make_text(LONG)
    assert_growth(
        lambda: cpu_seconds(pattern, short_text),
        lambda: cpu_seconds(pattern, long_text),
        Bounds(CEILING_S, NOISE_S, f"{LONG} characters", f"{SHORT}"),
    )


def child_cpu_seconds(script: Path, raw: str, env: Mapping[str, str], cwd: Path) -> float:
    """CPU seconds of `script` run as a guard is, on the command `raw`."""
    before = os.times()
    done = subprocess.run(
        [sys.executable, str(script)],
        env={**env, "CHOCK_RAW_COMMAND": raw},
        capture_output=True,
        check=False,
        cwd=cwd,
        timeout=60,
    )
    after = os.times()
    assert done.returncode == 0, done.stderr[-800:]
    return after.children_user + after.children_system - before.children_user - before.children_system


def assert_linear_child(
    script: Path, make_raw: Callable[[int], str], size: int, env: Mapping[str, str], cwd: Path
) -> None:
    """`assert_linear` for a script in a child process: `make_raw(size)` against four of a quarter of it."""
    short_raw, long_raw = make_raw(size // 4), make_raw(size)
    assert_growth(
        lambda: child_cpu_seconds(script, short_raw, env, cwd),
        lambda: child_cpu_seconds(script, long_raw, env, cwd),
        Bounds(CHILD_CEILING_S, CHILD_NOISE_S, f"size {size}", f"size {size // 4}"),
        lambda: child_cpu_seconds(script, "true", env, cwd),
    )

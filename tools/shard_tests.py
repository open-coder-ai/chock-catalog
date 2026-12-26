"""Run one deterministic slice of the suite: `pytest --shard 2/4` runs the second of four.

A test belongs to the slice its node id hashes to, so the slices partition whatever is collected --
none twice, none dropped -- with no list to keep. crc32 rather than hash(): every xdist worker
collects on its own and must keep the same tests, and hash() differs per process.

With `--shard-plan FILE` (tools/plan_shards.py) a test file named in the plan goes whole to the slice the plan
gives it, packed by the time it took last run so the slices finish together; every other test, including those of a
file too long to pack, keeps the hash. The plan must be for the same number of slices as the spec, or it is an error.
The slice starts with the file holding its longest recorded test, that test first: CI runs it with
`--maxschedchunk=1`, so the other cores take one test at a time and only one short test queues behind it.
"""

from __future__ import annotations

import zlib

import plan_shards
import pytest


def parse(spec: str) -> tuple[int, int]:
    """'2/4' -> (2, 4). Anything else is a usage error, never an empty or whole-suite run."""
    index, _, total = spec.partition("/")
    if not (index.isdecimal() and total.isdecimal() and 1 <= int(index) <= int(total)):
        message = f"--shard wants N/M with 1 <= N <= M, not {spec!r}"
        raise pytest.UsageError(message)
    return int(index), int(total)


def slice_of(nodeid: str, total: int) -> int:
    return zlib.crc32(nodeid.encode()) % total + 1


def add_option(parser: pytest.Parser) -> None:
    parser.addoption("--shard", default=None, metavar="N/M", help="run only slice N of M of the collected tests")
    parser.addoption("--shard-plan", default=None, metavar="FILE", help="pack whole test files by the plan's times")


def file_of(item: pytest.Item) -> str:
    return item.nodeid.partition("::")[0]


def plan_for(config: pytest.Config, total: int) -> dict:
    """The --shard-plan file for `total` slices; without one, the empty plan."""
    if not (path := config.getoption("--shard-plan")):
        return {"assignment": {}}
    try:
        plan = plan_shards.load_plan(path)
    except ValueError as exc:
        raise pytest.UsageError(str(exc)) from exc
    if plan["shards"] != total:
        message = f"{path} is a plan for {plan['shards']} shards, not {total}"
        raise pytest.UsageError(message)
    return plan


def longest_first(items: list[pytest.Item], longest: dict[str, list]) -> list[pytest.Item]:
    """The file of the longest recorded test present moved to the front, that test first; the rest keep their order."""
    present = [(*longest[f], f) for item in items if (f := file_of(item)) in longest and longest[f][1] == item.name]
    if not present:
        return items
    _, test, lead = max(present)
    return sorted(items, key=lambda item: (file_of(item) != lead, file_of(item) != lead or item.name != test))


def apply(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Keep this slice's items in place and report the rest as deselected."""
    spec = config.getoption("--shard")
    if spec is None:
        return
    index, total = parse(spec)
    plan = plan_for(config, total)
    kept, dropped = [], []
    for item in items:
        which = plan["assignment"].get(file_of(item)) or slice_of(item.nodeid, total)
        (kept if which == index else dropped).append(item)
    if dropped:
        config.hook.pytest_deselected(items=dropped)
    items[:] = longest_first(kept, plan.get("longest", {}))

"""The shared command reader and protect-agent-config's guard: a line of unbalanced quotes is read in linear time."""

from __future__ import annotations

import gc
import os
import subprocess
import sys
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace

import pytest
from policies import guardkit, linearkit
from trees import ROOT

POLICIES = guardkit.policies_with_shellparse()


@pytest.fixture(autouse=True)
def _repo_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name in (".git", ".claude", ".cursor", ".chock", "src", "docs"):
        (tmp_path / name).mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHOCK_HOOK_CWD", raising=False)
    return tmp_path


def _unbalanced(shape: str, size: int) -> str:
    return {
        "escaped": lambda: 'echo "' + '\\"' * (size // 2),
        "opened": lambda: 'echo "' + "'x' " * (size // 4),
        "alternating": lambda: "echo " + "a'b'c\"d" * (size // 7),
        "backslash": lambda: "echo 'a' " * (size // 9) + "\\",
        "clauses": lambda: 'echo "a; ' * (size // 8),
        "declares": lambda: "declare " * (size // 8),
    }[shape]()


SHAPES = ["escaped", "opened", "alternating", "backslash", "clauses", "declares"]
SIZE = 65_536
_LRU_CACHE = type(lru_cache(maxsize=1)(len))


def _cold_cpu_seconds(call: Callable[[str], object], raw: str) -> float:
    """CPU seconds of `call(raw)` with every lru_cache emptied first: a repeat would be answered from one."""
    for found in gc.get_objects():
        if isinstance(found, _LRU_CACHE):
            found.cache_clear()
    return linearkit.cpu_seconds(SimpleNamespace(search=call), raw)


def _assert_read_in_linear_time(call: Callable[[str], object], shape: str) -> None:
    short_raw, long_raw = _unbalanced(shape, SIZE // 4), _unbalanced(shape, SIZE)
    linearkit.assert_growth(
        lambda: _cold_cpu_seconds(call, short_raw),
        lambda: _cold_cpu_seconds(call, long_raw),
        linearkit.Bounds(linearkit.CEILING_S, linearkit.NOISE_S, f"size {SIZE}", f"size {SIZE // 4}"),
    )


_TIMER = """
import sys
from policies import guardkit
from policies.test_shellparse_unbalanced_time import _assert_read_in_linear_time
policy, shape = sys.argv[1:3]
sp, guard = guardkit.load_shellparse(policy), guardkit.load_guard("protect-agent-config")
for call in (sp.commands, guard.check):
    _assert_read_in_linear_time(call, shape)
"""


@lru_cache(maxsize=8)  # cached as the reader's segments are
def _quadratic_read(raw: str) -> int:
    return sum(raw.count("\x00\x01", at) for at in range(0, len(raw), 8))


@pytest.mark.parametrize("shape", SHAPES)
def test_the_reader_timing_refuses_a_cached_quadratic_reader(shape: str) -> None:
    with pytest.raises(AssertionError, match="times as long"):
        _assert_read_in_linear_time(_quadratic_read, shape)


@pytest.mark.parametrize("policy", POLICIES)
@pytest.mark.parametrize("shape", SHAPES)
def test_a_line_of_unbalanced_quotes_is_read_in_linear_time(shape: str, policy: str) -> None:
    """CPU time, not wall time: a guard that outruns the engine's 30 s is escalated by the engine, but a client that stops the hook first may allow.

    Timed in a child process, as a hook runs, outside the coverage tracer, which slows a python loop several times over.
    """
    env = {k: v for k, v in os.environ.items() if not k.startswith(("COV", "COVERAGE"))}
    env["PYTHONPATH"] = os.pathsep.join(str(ROOT / d) for d in ("tests", "tools"))
    done = subprocess.run(
        [sys.executable, "-c", _TIMER, policy, shape],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert done.returncode == 0, (shape, done.stderr[-800:])

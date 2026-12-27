"""linearkit's growth check for a child process: it refuses quadratic growth and a child that is far too slow."""

from __future__ import annotations

from pathlib import Path

import pytest
import untraced
from policies import linearkit

# Children that cost what their command's length says: its square, the length, and three times the length.
PLANTED = "import os\nfor _ in range({cost}):\n    pass\n"
LENGTH = "len(os.environ['CHOCK_RAW_COMMAND'])"


def planted(tmp_path: Path, cost: str) -> Path:
    path = tmp_path / "child.py"
    path.write_text(PLANTED.format(cost=cost), encoding="utf-8")
    return path


def test_the_child_growth_check_refuses_a_quadratic_child(tmp_path: Path) -> None:
    script = planted(tmp_path, f"{LENGTH} ** 2")
    with pytest.raises(AssertionError, match="times as long"):
        linearkit.assert_linear_child(script, lambda n: "x" * n, 4000, untraced.clean_env(), tmp_path)


@pytest.mark.parametrize("factor", [1, 3], ids=["as-it-is", "three-times-as-slow"])
def test_the_child_growth_check_passes_a_linear_child(tmp_path: Path, factor: int) -> None:
    script = planted(tmp_path, f"{LENGTH} * {1000 * factor}")
    linearkit.assert_linear_child(script, lambda n: "x" * n, 4000, untraced.clean_env(), tmp_path)


def test_the_child_ceiling_refuses_a_linear_child_that_is_too_slow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(linearkit, "CHILD_CEILING_S", 0.0)
    with pytest.raises(AssertionError, match="ceiling"):
        linearkit.assert_linear_child(planted(tmp_path, "1"), lambda n: "x" * n, 4, untraced.clean_env(), tmp_path)

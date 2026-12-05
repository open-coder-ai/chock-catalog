"""ask-uncommitted-deletes leaves to block-destructive-commands what it already judges, and adds nothing there."""

from __future__ import annotations

from pathlib import Path

import pytest
from policies import guardkit
from policies.test_ask_uncommitted_deletes import GUARD, POLICY, build

DESTRUCTIVE = guardkit.load_guard("block-destructive-commands")
GUARD_SHAPES = guardkit.load_guard(POLICY, "delete_shapes")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    return build(tmp_path)


DESTRUCTIVE_OWNS = [
    ("git checkout .", 1),
    ("git checkout -- .", 1),
    ("git restore .", 1),
    ("git restore -W .", 1),
    ("git clean -fd", 1),
    ("git reset --hard", 1),
    ("rm -rf .", 1),
    ("rm -rf ..", 1),
    ("rm -rf ~", 1),
    ("rm -rf /", 1),
    ("rm -r .git", 1),
    ("rm -rf scratch", 3),
    ("rm -rf src", 3),
    ("rm -fr notes.txt", 3),
]


@pytest.mark.parametrize(("command", "theirs"), DESTRUCTIVE_OWNS)
def test_what_block_destructive_commands_already_judges_is_left_to_it(command: str, theirs: int, repo: Path) -> None:
    """Its verdict is the one pinned here (this policy changes no production policy) and this guard adds nothing."""
    verdict = DESTRUCTIVE.check(command)
    assert verdict
    assert verdict[0] == theirs
    assert GUARD.check(command, repo) is None


def test_the_safe_folder_list_matches_the_one_block_destructive_commands_reads() -> None:
    files = guardkit.load_guard("block-destructive-commands", "chock_destructive/files")
    assert GUARD_SHAPES.SAFE_DIRS == files.SAFE_DIRS

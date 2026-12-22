"""select_tests.py: a change to a file check_data_tables.py reads also runs the test that judges the real tables."""

from __future__ import annotations

from pathlib import Path

import check_data_tables
import pytest
import select_tests
from build_tools.selkit import write

READER = select_tests.DATA_READER


def test_every_real_table_runs_the_test_that_reads_the_tables() -> None:
    """The diff is one file: FULL, or the reader in the test files and in the whole-file (residual) run."""
    root = select_tests.ROOT
    assert (root / READER).is_file()
    tables = [p.relative_to(root).as_posix() for p in check_data_tables.tables(root)]
    ids, graph = set(select_tests.policy_ids(root)), select_tests.import_graph(root)
    back = select_tests.importers(graph)
    missed = [
        rel
        for rel in tables
        if (found := select_tests.attribute(root, rel, ids, graph, back)) is not None and READER not in found[1]
    ]
    assert missed == []
    one = next(rel for rel in tables if select_tests.policy_of(rel, ids))
    full, _, tests = select_tests.select(root, [one])
    assert full or (READER in tests and READER in select_tests.residual(root, [one]))


@pytest.mark.parametrize(
    "changed",
    [
        "base/alpha/implementations/data/ioc.json",
        "base/alpha/implementations/pkg/data/nested/names.json",
        "base/alpha/DATA/names.JSON",
        "base/alpha/data/names.json.bak",
        "compliance/gamma/data/rules.json",
        "docs/beta/data/names.json",
    ],
)
def test_a_data_file_of_a_policy_adds_the_reader_to_that_policys_selection(tree: Path, changed: str) -> None:
    write(tree, changed)
    plain = "/".join(changed.split("/")[:2]) + "/manifest.yaml"
    write(tree, plain)
    full, policies, tests = select_tests.select(tree, [changed])
    assert not full
    assert (policies, tests - {READER}) == select_tests.select(tree, [plain])[1:]
    assert READER in tests
    assert READER in select_tests.residual(tree, [changed])


@pytest.mark.parametrize("link", ["base/alpha/data", "base/alpha/data/names.json"])
def test_a_symlink_the_check_reports_adds_the_reader(tree: Path, link: str) -> None:
    write(tree, "base/alpha/real.txt")
    (tree / link).parent.mkdir(parents=True, exist_ok=True)
    (tree / link).symlink_to(tree / "base/alpha/real.txt")
    assert READER in select_tests.select(tree, [link])[2]


@pytest.mark.parametrize(
    "changed",
    ["base/alpha/data.json", "base/alpha/data/notes.md", "base/alpha/metadata/names.json"],
)
def test_a_file_the_check_does_not_read_does_not_add_it(tree: Path, changed: str) -> None:
    write(tree, changed)
    assert READER not in select_tests.select(tree, [changed])[2]


def test_a_path_that_only_folds_to_a_data_table_is_full(tree: Path) -> None:
    """check_data_tables.py compares names after NFKC; a name outside ASCII is not guessed at."""
    wide = "base/alpha/\uff44\uff41\uff54\uff41/names.json"
    write(tree, wide)
    assert select_tests.select(tree, [wide])[0]

"""block-wildcard-iam judges only files iam-policy-scan does not read whole, and the two lists cannot drift apart."""

from __future__ import annotations

import importlib
import sys

import pytest
import yaml
from policies import gatekit
from trees import ROOT

SCAN_IMPL = ROOT / "agentic-security" / "iam-policy-scan" / "implementations"
#: block-wildcard-iam's applies_to.paths before R13-6e, the lower bound of what it may drop.
BEFORE = frozenset(
    f"*{s}"
    for s in (
        *(".tf", ".tfvars", ".hcl", ".bicep", ".template", ".json", ".yaml", ".yml"),
        *(".sh", ".bash", ".ps1", ".ts", ".java", ".cs", ".go"),
    )
)


@pytest.fixture(scope="module")
def kind_of():
    sys.path.insert(0, str(SCAN_IMPL))
    try:
        imported = importlib.import_module("iamscan.files").kind_of
    finally:
        sys.path.remove(str(SCAN_IMPL))
    return imported


def scope() -> frozenset[str]:
    manifest = yaml.safe_load((gatekit.policy_dir("block-wildcard-iam") / "manifest.yaml").read_text(encoding="utf-8"))
    return frozenset(manifest["applies_to"]["paths"])


def test_every_path_in_scope_is_a_suffix_iam_policy_scan_does_not_read(kind_of) -> None:
    read_whole = sorted(p for p in scope() if kind_of("x" + p.removeprefix("*")) is not None)
    assert read_whole == [], f"iam-policy-scan reads these whole; drop them from block-wildcard-iam: {read_whole}"


def test_every_path_the_scope_dropped_is_read_by_iam_policy_scan(kind_of) -> None:
    dropped = sorted(p for p in BEFORE - scope() if kind_of("x" + p.removeprefix("*")) is None)
    assert dropped == [], f"dropped from block-wildcard-iam but iam-policy-scan does not read them: {dropped}"

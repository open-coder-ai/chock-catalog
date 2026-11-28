"""iam-policy-scan 0.1.5 (R13-6d): a test fixture that passes only through the waiver."""

from __future__ import annotations

import json
from pathlib import Path

from policies.iamkit import doc, found, repo_with, rules

BLOCK = "block"
SIDECAR = ".chock/iam-policy-scan.json"
FIXTURE = "tests/fixtures/overbroad_policy.json"
ADMIN = {"Effect": "Allow", "Action": ["*"], "Resource": "*"}


def sidecar(sig: str) -> str:
    entry = {"path": FIXTURE, "rule": "iam-admin-grant", "id": sig, "reason": "test fixture"}
    return json.dumps({"version": 1, "waive": [entry]})


def test_a_test_fixture_is_not_exempt_by_its_path() -> None:
    assert rules(FIXTURE, doc(ADMIN)) == [("iam-admin-grant", BLOCK)]


def test_a_test_fixture_passes_through_the_sidecar_waiver_in_a_persons_commit() -> None:
    (hit,) = found({FIXTURE: doc(ADMIN)})
    assert found({FIXTURE: doc(ADMIN), SIDECAR: sidecar(hit.sig)}) == []


def test_the_same_waiver_added_in_an_agents_write_is_refused(tmp_path: Path) -> None:
    (hit,) = found({FIXTURE: doc(ADMIN)})
    repo = repo_with(tmp_path, {})
    assert [f.rule for f in found({FIXTURE: doc(ADMIN), SIDECAR: sidecar(hit.sig)}, "tool_use", repo)] == [
        "iam-admin-grant"
    ]

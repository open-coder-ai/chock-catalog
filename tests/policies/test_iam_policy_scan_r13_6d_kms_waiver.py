"""iam-policy-scan 0.1.5 (R13-6d): the KMS default key policy, and a test fixture that passes only through the waiver."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from policies.iamkit import IMPL, doc, found, repo_with, rules

BLOCK = "block"
ACCOUNT = "111122223333"
OTHER = "999988887777"
SIDECAR = ".chock/iam-policy-scan.json"
FIXTURE = "tests/fixtures/overbroad_policy.json"
ADMIN = {"Effect": "Allow", "Action": ["*"], "Resource": "*"}


def key_policy(*statements: dict) -> str:
    return doc(*statements)


def root(account: str = ACCOUNT, **more: object) -> dict:
    return {
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "kms:*",
        "Resource": "*",
        **more,
    }


def test_the_kms_default_key_policy_statement_is_silent() -> None:
    assert rules("kms/key.json", key_policy(root())) == []


@pytest.mark.parametrize(
    "principal",
    [
        {"AWS": ACCOUNT},
        {"AWS": [f"arn:aws:iam::{ACCOUNT}:root"]},
        {"aws": f"arn:aws-cn:iam::{ACCOUNT}:root"},
    ],
)
def test_the_default_key_policy_may_name_its_account_root_as_an_id_or_in_another_partition(principal: dict) -> None:
    assert rules("key.json", key_policy(root(Principal=principal))) == []


def test_the_default_key_policy_in_yaml_is_silent() -> None:
    text = (
        f"Statement:\n  - Effect: Allow\n    Principal:\n      AWS: arn:aws:iam::{ACCOUNT}:root\n"
        "    Action: kms:*\n    Resource: '*'\n"
    )
    assert rules("key.yaml", text) == []


def test_the_default_key_policy_beside_a_key_administrator_statement_is_silent() -> None:
    admin = {
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:role/admin"},
        "Action": ["kms:Describe*", "kms:List*"],
        "Resource": "*",
    }
    assert rules("key.json", key_policy(root(), admin)) == []


def test_the_default_key_policy_in_a_terraform_policy_document_is_silent() -> None:
    text = (
        'data "aws_iam_policy_document" "key" {\n  statement {\n    effect = "Allow"\n    actions = ["kms:*"]\n'
        f'    resources = ["*"]\n    principals {{\n      type = "AWS"\n      identifiers = ["arn:aws:iam::{ACCOUNT}:root"]\n'
        "    }\n  }\n}\n"
    )
    assert rules("key.tf", text) == []


def test_the_default_key_policy_in_a_jsonencode_is_silent() -> None:
    text = (
        'resource "aws_kms_key" "k" {\n  policy = jsonencode({\n    Statement = [{\n      Effect = "Allow"\n'
        f'      Principal = {{ AWS = "arn:aws:iam::{ACCOUNT}:root" }}\n      Action = "kms:*"\n      Resource = "*"\n    }}]\n  }})\n}}\n'
    )
    assert rules("key.tf", text) == []


@pytest.mark.parametrize(
    "principal",
    [
        {"AWS": f"arn:aws:iam::{ACCOUNT}:role/deploy"},
        {"AWS": f"arn:aws:iam::{ACCOUNT}:user/dana"},
        {"AWS": f"arn:aws:iam::{ACCOUNT}:root/x"},
        {"AWS": "*"},
        {"AWS": [f"arn:aws:iam::{ACCOUNT}:root", f"arn:aws:iam::{OTHER}:root"]},
        {"AWS": f"arn:aws:iam::{ACCOUNT}:root", "Service": "kms.amazonaws.com"},
        {"Service": "kms.amazonaws.com"},
        {"AWS": "12345"},
        "*",
    ],
)
def test_kms_star_for_any_other_principal_still_refuses(principal: object) -> None:
    assert rules("key.json", key_policy(root(Principal=principal))) != []


@pytest.mark.parametrize(
    "change",
    [
        {"Action": ["kms:*", "s3:*"]},
        {"Action": "*"},
        {"Resource": "arn:aws:kms:eu-west-1:111122223333:key/k"},
        {"Resource": ["*", "arn:aws:s3:::b"]},
        {"Condition": {"StringEquals": {"kms:CallerAccount": ACCOUNT}}},
        {"NotAction": "kms:Decrypt", "Action": None},
    ],
)
def test_a_key_statement_of_any_other_shape_is_still_refused(change: dict) -> None:
    statement = {k: v for k, v in {**root(), **change}.items() if v is not None}
    assert rules("key.json", key_policy(statement)) != []


def test_a_denied_kms_star_is_silent_as_every_deny_is() -> None:
    assert rules("key.json", key_policy(root(Effect="Deny"))) == []


def test_two_accounts_roots_with_kms_star_in_one_document_are_both_refused() -> None:
    assert [r for r, _ in rules("key.json", key_policy(root(), root(OTHER)))] == ["iam-service-wildcard"] * 2


def test_the_same_account_root_twice_is_one_account_and_silent() -> None:
    assert rules("key.json", key_policy(root(), root(Sid="again"))) == []


def test_a_foreign_root_in_another_document_is_judged_by_its_own_document() -> None:
    assert rules("key.json", key_policy(root(OTHER))) == []
    assert [r for r, _ in rules("key.json", key_policy(root(), {**root(OTHER), "Action": "kms:*"}))] == [
        "iam-service-wildcard"
    ] * 2


def test_a_single_statement_held_as_a_mapping_is_read_like_a_list_of_one() -> None:
    assert rules("key.json", json.dumps({"Statement": root()})) == []


def test_the_default_key_grant_shape_lives_in_a_dated_data_file() -> None:
    data = json.loads((IMPL / "iamscan" / "data" / "kms_default_key_policy.json").read_text(encoding="utf-8"))
    assert (data["action"], data["resource"], data["kind"], data["as_of"]) == ("kms:*", "*", "curated", "2026-11-15")
    assert data["source"].startswith("https://docs.aws.amazon.com/kms/")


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

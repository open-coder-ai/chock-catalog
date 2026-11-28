"""iam-policy-scan 0.1.5 (R13-6d): AWS's default key-policy grant is silent for the document's own account and asks for a literal id."""

from __future__ import annotations

import json

import pytest
from policies.iamkit import IMPL, doc, rules

ASK, BLOCK = "ask", "block"
SUB = "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"
TF_ROOT = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"


def root(principal: object, **more: object) -> dict:
    return {"Effect": "Allow", "Principal": {"AWS": principal}, "Action": "kms:*", "Resource": "*", **more}


def literal(account: str = "111122223333", **more: object) -> dict:
    return root(f"arn:aws:iam::{account}:root", **more)


def verdicts(*statements: dict) -> list[tuple[str, str]]:
    return rules("kms/key.json", doc(*statements))


@pytest.mark.parametrize(
    "principal",
    [
        {"Fn::Sub": SUB},
        {"Fn::Sub": [SUB, {}]},
        {"Fn::Sub": "arn:aws:iam::${AWS::AccountId}:root"},
        {"Fn::Join": ["", ["arn:aws:iam::", {"Ref": "AWS::AccountId"}, ":root"]]},
        {"Fn::Sub": "${AWS::AccountId}"},
    ],
)
def test_a_root_named_by_the_documents_own_account_is_silent(principal: object) -> None:
    assert verdicts(root(principal)) == []


def test_a_one_element_list_of_the_own_account_root_is_silent() -> None:
    assert verdicts(root([{"Fn::Sub": SUB}])) == []


def test_the_own_account_root_in_yaml_sub_form_is_silent() -> None:
    text = (
        f"Statement:\n  - Effect: Allow\n    Principal:\n      AWS: !Sub {SUB}\n    Action: kms:*\n    Resource: '*'\n"
    )
    assert rules("key.yaml", text) == []


def terraform(identifier: str, actions: str = '["kms:*"]') -> str:
    return (
        'data "aws_iam_policy_document" "key" {\n  statement {\n    effect = "Allow"\n'
        f'    actions = {actions}\n    resources = ["*"]\n    principals {{\n      type = "AWS"\n'
        f"      identifiers = [{identifier}]\n    }}\n  }}\n}}\n"
    )


def test_a_terraform_root_through_aws_caller_identity_is_silent() -> None:
    assert rules("key.tf", terraform(f'"{TF_ROOT}"')) == []


def test_a_terraform_root_by_literal_id_asks() -> None:
    assert rules("key.tf", terraform('"arn:aws:iam::111122223333:root"')) == [("kms-key-root-literal", ASK)]


@pytest.mark.parametrize(
    "identifier",
    ['"arn:aws:iam::${var.account}:root"', "var.root", '"arn:aws:iam::${data.aws_caller_identity.current.arn}:root"'],
)
def test_a_terraform_root_by_anything_else_is_refused_as_before(identifier: str) -> None:
    assert rules("key.tf", terraform(identifier)) == [("iam-service-wildcard", BLOCK)]


def test_a_terraform_identifier_list_of_unlike_length_is_not_read_as_a_template() -> None:
    assert rules("key.tf", terraform(f'"{TF_ROOT}", var.other')) == [("iam-service-wildcard", BLOCK)]


@pytest.mark.parametrize("account", ["111122223333", "999988887777"])
def test_a_root_by_literal_id_asks_and_is_never_silent_or_a_block(account: str) -> None:
    assert verdicts(literal(account)) == [("kms-key-root-literal", ASK)]


def test_a_bare_literal_account_id_asks() -> None:
    assert verdicts(root("111122223333")) == [("kms-key-root-literal", ASK)]


def test_the_own_account_root_beside_a_literal_other_account_asks_for_the_literal_only() -> None:
    assert verdicts(root({"Fn::Sub": SUB}), literal("999988887777")) == [("kms-key-root-literal", ASK)]


@pytest.mark.parametrize(
    "condition",
    [{"StringEquals": {"kms:ViaService": "s3.eu-west-1.amazonaws.com"}}, {"Bool": {"aws:SecureTransport": "true"}}],
)
def test_a_root_with_any_condition_is_judged_as_before(condition: dict) -> None:
    assert verdicts(literal(Condition=condition)) == [("iam-service-wildcard", BLOCK)]
    assert verdicts(root({"Fn::Sub": SUB}, Condition=condition)) == [("iam-service-wildcard", BLOCK)]


@pytest.mark.parametrize(
    "principal",
    [
        {"Fn::Sub": "arn:aws:iam::${AWS::AccountId}:role/deploy"},
        {"Fn::Sub": "arn:aws:iam::${AWS::AccountId}:root/x"},
        {"Fn::Sub": "arn:aws:iam::${Other}:root"},
        {"Fn::Sub": 5},
        {"Fn::Sub": []},
        {"Fn::Join": ["", "x"]},
        {"Fn::Join": [5, ["a"]]},
        {"Fn::Join": ["", [{"Fn::GetAtt": "a.b"}]]},
        {"Ref": "AWS::AccountId"},
        {"Fn::Sub": SUB, "x": 1},
        f"arn:aws:iam::{'1' * 11}:root",
        "arn:aws:iam::*:root",
        "*",
        {"Service": "kms.amazonaws.com"},
    ],
)
def test_any_other_principal_is_judged_as_before(principal: object) -> None:
    assert verdicts(root(principal)) != []
    assert ("kms-key-root-literal", ASK) not in verdicts(root(principal))


@pytest.mark.parametrize(
    "principal",
    [
        {"AWS": "arn:aws:iam::111122223333:role/deploy"},
        {"AWS": ["arn:aws:iam::111122223333:root", "arn:aws:iam::999988887777:root"]},
        {"AWS": "arn:aws:iam::111122223333:root", "Service": "kms.amazonaws.com"},
        {"Service": "kms.amazonaws.com"},
        "*",
    ],
)
def test_kms_star_for_another_principal_is_refused_as_before(principal: object) -> None:
    assert verdicts({"Effect": "Allow", "Principal": principal, "Action": "kms:*", "Resource": "*"}) != []
    assert ("kms-key-root-literal", ASK) not in verdicts(
        {"Effect": "Allow", "Principal": principal, "Action": "kms:*", "Resource": "*"}
    )


@pytest.mark.parametrize(
    "change",
    [
        {"Action": ["kms:*", "s3:*"]},
        {"Action": "*"},
        {"Resource": "arn:aws:kms:eu-west-1:111122223333:key/k"},
        {"Resource": ["*", "arn:aws:s3:::b"]},
        {"NotAction": "kms:Decrypt", "Action": None},
    ],
)
def test_a_root_statement_of_any_other_shape_is_refused_as_before(change: dict) -> None:
    statement = {k: v for k, v in {**literal(), **change}.items() if v is not None}
    assert verdicts(statement) != []
    assert ("kms-key-root-literal", ASK) not in verdicts(statement)


def test_a_denied_kms_star_is_silent_as_every_deny_is() -> None:
    assert verdicts(literal(Effect="Deny")) == []


def test_the_data_file_names_the_shape_its_source_and_the_check_it_did_not_make() -> None:
    data = json.loads((IMPL / "iamscan" / "data" / "kms_default_key_policy.json").read_text(encoding="utf-8"))
    assert (data["action"], data["resource"], data["kind"]) == ("kms:*", "*", "curated")
    assert data["source"].startswith("https://docs.aws.amazon.com/kms/")
    assert "2026-11-27" in data["note"]
    assert data["own_principal"]
    assert data["literal_principal"]

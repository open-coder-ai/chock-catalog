"""iam-policy-scan 0.1.5 (R13-6d): Azure role definitions and in-file Terraform variable defaults."""

from __future__ import annotations

import json

import pytest
from policies.iamkit import found, rules

BLOCK = "block"


ROLE = {"Name": "all", "IsCustom": True, "Actions": ["*"], "AssignableScopes": ["/subscriptions/x"]}


@pytest.mark.parametrize("key", ["Actions", "actions"])
def test_an_azure_role_definition_with_every_action_blocks(key: str) -> None:
    text = json.dumps({"Name": "all", key: ["*"], "AssignableScopes": ["/subscriptions/x"]})
    assert rules("role.json", text) == [("azure-role-wildcard", BLOCK)]


def test_an_azure_role_definition_with_every_action_blocks_beside_not_actions() -> None:
    text = json.dumps({"actions": ["*"], "notActions": ["Microsoft.Authorization/*/Delete"]})
    assert rules("role.json", text) == [("azure-role-wildcard", BLOCK)]


def test_an_arm_role_definition_blocks_once_through_its_permissions() -> None:
    template = {
        "resources": [
            {
                "type": "Microsoft.Authorization/roleDefinitions",
                "properties": {"roleName": "x", "permissions": [{"actions": ["*"]}], "assignableScopes": ["/"]},
            }
        ]
    }
    assert rules("template.json", json.dumps(template)) == [("azure-role-wildcard", BLOCK)]


def test_an_arm_permission_entry_that_names_not_actions_is_reported_once() -> None:
    template = {"properties": {"permissions": [{"actions": ["*"], "notActions": []}], "assignableScopes": ["/"]}}
    assert rules("template.json", json.dumps(template)) == [("azure-role-wildcard", BLOCK)]


def test_an_azure_role_definition_in_yaml_blocks() -> None:
    assert rules("role.yaml", "Name: all\nActions:\n  - '*'\nAssignableScopes:\n  - /subscriptions/x\n") == [
        ("azure-role-wildcard", BLOCK)
    ]


@pytest.mark.parametrize(
    "actions", [["Microsoft.Compute/*"], ["*/read"], ["Microsoft.Storage/storageAccounts/read"], []]
)
def test_an_azure_role_definition_with_named_or_partial_actions_is_silent(actions: list[str]) -> None:
    assert rules("role.json", json.dumps({**ROLE, "Actions": actions})) == []


@pytest.mark.parametrize(
    "text",
    [
        json.dumps({"actions": ["*"]}),
        json.dumps({"permissions": {"actions": "read"}}),
        json.dumps({"permissions": ["tabs"], "actions": ["*"]}),
        json.dumps({**ROLE, "Actions": "Microsoft.Compute/*"}),
        json.dumps({"DataActions": ["*"], "AssignableScopes": ["/"]}),
    ],
)
def test_an_actions_list_that_is_not_an_azure_role_definition_is_silent(text: str) -> None:
    assert rules("config.json", text) == []


def test_a_terraform_role_definition_with_every_action_blocks() -> None:
    text = (
        'resource "azurerm_role_definition" "r" {\n  name = "all"\n  scope = data.azurerm_subscription.s.id\n'
        '  permissions {\n    actions = ["*"]\n    not_actions = []\n  }\n}\n'
    )
    (hit,) = found({"role.tf": text})
    assert (hit.rule, hit.tier, hit.line) == ("azure-role-wildcard", BLOCK, 5)


@pytest.mark.parametrize(
    "permissions",
    ['actions = ["Microsoft.Compute/*"]', 'actions = ["*/read"]', "actions = var.actions", 'not_actions = ["*"]', ""],
)
def test_a_terraform_role_definition_with_named_actions_is_silent(permissions: str) -> None:
    text = f'resource "azurerm_role_definition" "r" {{\n  name = "r"\n  permissions {{\n    {permissions}\n  }}\n}}\n'
    assert rules("role.tf", text) == []


BICEP_ROLE = (
    "resource def 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {{\n  name: guid('x')\n  properties: {{\n"
    "    roleName: 'x'\n    permissions: [\n      {{\n        {actions}\n      }}\n    ]\n  }}\n}}\n"
)


@pytest.mark.parametrize(
    "actions", ["actions: ['*']", "actions: [\n          '*'\n        ]", "actions: ['read', '*']"]
)
def test_a_bicep_role_definition_with_every_action_blocks(actions: str) -> None:
    assert rules("role.bicep", BICEP_ROLE.format(actions=actions)) == [("azure-role-wildcard", BLOCK)]


@pytest.mark.parametrize(
    "actions", ["actions: ['Microsoft.Compute/*']", "dataActions: ['*']", "notActions: ['*']", "actions: []"]
)
def test_a_bicep_role_definition_with_named_actions_is_silent(actions: str) -> None:
    assert rules("role.bicep", BICEP_ROLE.format(actions=actions)) == []


def test_a_bicep_resource_that_is_not_a_role_definition_is_silent() -> None:
    text = "resource sa 'Microsoft.Storage/storageAccounts@2023-01-01' = {\n  name: 'x'\n  actions: ['*']\n}\n"
    assert rules("storage.bicep", text) == []


TF_VAR = (
    'variable "acts" {{\n  default = {default}\n}}\n\ndata "aws_iam_policy_document" "d" {{\n  statement {{\n'
    '    effect = "Allow"\n    actions = {use}\n    resources = ["*"]\n  }}\n}}\n'
)


@pytest.mark.parametrize("default", ['["*"]', '"*"', '["s3:GetObject", "*"]'])
def test_a_variable_whose_default_in_the_file_is_a_wildcard_blocks(default: str) -> None:
    assert rules("v.tf", TF_VAR.format(default=default, use="var.acts")) == [("iam-admin-grant", BLOCK)]


def test_a_variable_default_is_read_where_it_is_used_inside_a_jsonencode() -> None:
    text = (
        'variable "acts" {\n  default = ["*"]\n}\n\nresource "aws_iam_policy" "p" {\n  policy = jsonencode({\n'
        '    Statement = [{ Effect = "Allow", Action = var.acts, Resource = "*" }]\n  })\n}\n'
    )
    assert rules("v.tf", text) == [("iam-admin-grant", BLOCK)]


@pytest.mark.parametrize(
    "default", ['["s3:GetObject"]', '"s3:GetObject"', "[]", "var.other", '["a", var.other]', "{ a = 1 }", "null"]
)
def test_a_variable_default_that_is_not_a_wildcard_is_silent(default: str) -> None:
    assert rules("v.tf", TF_VAR.format(default=default, use="var.acts")) == []


@pytest.mark.parametrize(
    "use", ["var.missing", "var.acts[0]", "var.acts_more", "var.acts.x", 'concat(var.acts, ["s3:Get*"])', "local.acts"]
)
def test_a_reference_the_file_does_not_settle_stays_unknown(use: str) -> None:
    assert rules("v.tf", TF_VAR.format(default='["*"]', use=use)) == []


def test_a_variable_set_in_another_file_is_unknown() -> None:
    text = TF_VAR.format(default='["*"]', use="var.acts").split("data ", 1)[1]
    assert rules("main.tf", "data " + text) == []


def test_a_variable_with_no_default_or_a_second_label_is_unknown() -> None:
    bare = TF_VAR.replace("  default = {default}\n", "")
    assert rules("v.tf", bare.format(use="var.acts")) == []
    assert rules("v.tf", TF_VAR.format(default='["*"]', use="var.acts").replace('"acts"', '"acts" "x"')) == []


def test_a_name_that_only_looks_like_a_reference_inside_a_string_is_not_one() -> None:
    text = TF_VAR.format(default=r'"say \"hi\""', use='["s3:GetObject"]').replace(
        'resources = ["*"]', 'resources = ["arn:aws:s3:::var.acts"]'
    )
    assert rules("v.tf", text) == []

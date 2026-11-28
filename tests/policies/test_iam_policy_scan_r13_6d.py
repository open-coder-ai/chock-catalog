"""iam-policy-scan 0.1.5 (R13-6d): GCP basic roles, Azure role definitions, Terraform k8s bindings, in-file variable defaults, the KMS default key policy."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from policies.iamkit import IMPL, doc, found, repo_with, rules

BLOCK, ASK = "block", "ask"
ACCOUNT = "111122223333"
OTHER = "999988887777"
SIDECAR = ".chock/iam-policy-scan.json"
FIXTURE = "tests/fixtures/overbroad_policy.json"
ADMIN = {"Effect": "Allow", "Action": ["*"], "Resource": "*"}


def tf_binding(kind: str, name: str) -> str:
    return (
        f'resource "{kind}" "b" {{\n  metadata {{ name = "b" }}\n  role_ref {{\n'
        f'    api_group = "rbac.authorization.k8s.io"\n    kind = "ClusterRole"\n    name = "{name}"\n  }}\n'
        '  subject {\n    kind = "User"\n    name = "dana"\n  }\n}\n'
    )


@pytest.mark.parametrize(
    ("kind", "tier"),
    [
        ("kubernetes_cluster_role_binding", BLOCK),
        ("kubernetes_cluster_role_binding_v1", BLOCK),
        ("kubernetes_role_binding", ASK),
        ("kubernetes_role_binding_v1", ASK),
    ],
)
def test_a_terraform_binding_to_cluster_admin_gets_the_tier_of_its_yaml_twin(kind: str, tier: str) -> None:
    assert rules("rbac.tf", tf_binding(kind, "cluster-admin")) == [("k8s-cluster-admin-binding", tier)]


def test_a_terraform_binding_to_cluster_admin_is_read_in_any_case() -> None:
    assert rules("rbac.tf", tf_binding("kubernetes_cluster_role_binding", "Cluster-Admin")) == [
        ("k8s-cluster-admin-binding", BLOCK)
    ]


@pytest.mark.parametrize("name", ["view", "edit", "cluster-admin-readonly"])
def test_a_terraform_binding_to_another_role_is_silent(name: str) -> None:
    assert rules("rbac.tf", tf_binding("kubernetes_cluster_role_binding", name)) == []


def test_a_terraform_binding_whose_role_is_computed_is_silent() -> None:
    text = tf_binding("kubernetes_cluster_role_binding", "x").replace('"x"', "var.role")
    assert rules("rbac.tf", text) == []


def test_a_terraform_binding_with_no_role_ref_is_silent() -> None:
    text = 'resource "kubernetes_cluster_role_binding" "b" {\n  metadata { name = "b" }\n}\n'
    assert rules("rbac.tf", text) == []


def test_a_terraform_binding_id_follows_its_subjects_not_its_label() -> None:
    first = found({"a.tf": tf_binding("kubernetes_cluster_role_binding", "cluster-admin")})
    renamed = found({"a.tf": tf_binding("kubernetes_cluster_role_binding", "cluster-admin").replace('"b" {', '"c" {')})
    other = found({"a.tf": tf_binding("kubernetes_cluster_role_binding", "cluster-admin").replace("dana", "eli")})
    assert first[0].key == renamed[0].key != other[0].key


def gcp_member(role: str, kind: str = "google_project_iam_member") -> str:
    return f'resource "{kind}" "m" {{\n  role = "{role}"\n  member = "user:a@example.com"\n}}\n'


@pytest.mark.parametrize("role", ["roles/owner", "roles/editor"])
@pytest.mark.parametrize(
    "kind",
    [
        "google_project_iam_member",
        "google_project_iam_binding",
        "google_folder_iam_member",
        "google_organization_iam_binding",
        "google_storage_bucket_iam_member",
    ],
)
def test_a_basic_gcp_role_bound_in_terraform_blocks(role: str, kind: str) -> None:
    assert rules("gcp.tf", gcp_member(role, kind)) == [("gcp-basic-role", BLOCK)]


@pytest.mark.parametrize("role", ["roles/viewer", "roles/storage.objectViewer", "roles/owner-lite", "roles/ownerx"])
def test_another_gcp_role_in_terraform_is_silent(role: str) -> None:
    assert rules("gcp.tf", gcp_member(role)) == []


def test_a_basic_role_on_a_resource_that_is_not_an_iam_binding_is_silent() -> None:
    assert rules("gcp.tf", gcp_member("roles/owner", "google_project_iam_custom_role")) == []
    assert rules("gcp.tf", gcp_member("roles/owner", "google_storage_bucket")) == []


def test_a_gcp_role_held_in_a_variable_is_silent() -> None:
    assert rules("gcp.tf", 'resource "google_project_iam_member" "m" {\n  role = var.role\n  member = "x"\n}\n') == []


def test_a_binding_block_of_the_google_iam_policy_data_source_blocks() -> None:
    text = (
        'data "google_iam_policy" "p" {\n  binding {\n    role = "roles/editor"\n    members = ["user:a@example.com"]\n'
        '  }\n  binding {\n    role = "roles/viewer"\n    members = ["user:b@example.com"]\n  }\n}\n'
    )
    assert rules("policy.tf", text) == [("gcp-basic-role", BLOCK)]


def test_a_gcp_binding_id_follows_its_role_and_members() -> None:
    first = found({"a.tf": gcp_member("roles/owner")})
    other_role = found({"a.tf": gcp_member("roles/editor")})
    other_member = found({"a.tf": gcp_member("roles/owner").replace("user:a", "user:b")})
    assert len({first[0].key, other_role[0].key, other_member[0].key}) == 3


GCP_YAML = "bindings:\n  - role: {role}\n    members:\n      - user:a@example.com\n"


@pytest.mark.parametrize("role", ["roles/owner", "roles/editor"])
def test_a_basic_role_in_policy_yaml_bindings_blocks(role: str) -> None:
    (hit,) = found({"p.yaml": GCP_YAML.format(role=role)})
    assert (hit.rule, hit.tier, hit.line) == ("gcp-basic-role", BLOCK, 2)


def test_a_basic_role_in_policy_json_bindings_blocks_and_is_placed_at_its_key() -> None:
    text = json.dumps({"etag": "x", "bindings": [{"members": ["allUsers"], "role": "roles/owner"}]}, indent=2)
    (hit,) = found({"p.json": text})
    assert (hit.rule, hit.line) == ("gcp-basic-role", 8)


def test_only_the_basic_binding_of_several_is_reported() -> None:
    text = "bindings:\n  - role: roles/viewer\n    members: [a]\n  - role: roles/owner\n    members: [b]\n"
    assert [f.line for f in found({"p.yaml": text})] == [4]


@pytest.mark.parametrize(
    "text",
    [
        "bindings:\n  - role: roles/viewer\n    members: [a]\n",
        "bindings: 5\n",
        "bindings:\n  - just text\n",
        "role: roles/owner\n",
    ],
)
def test_other_bindings_and_a_bare_role_are_silent(text: str) -> None:
    assert rules("p.yaml", text) == []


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
    assert (data["action"], data["resource"], data["kind"], data["as_of"]) == ("kms:*", "*", "curated", "2026-11-28")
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

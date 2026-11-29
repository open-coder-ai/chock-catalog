"""iam-policy-scan 0.1.5 (R13-6d): Terraform Kubernetes bindings and GCP basic roles."""

from __future__ import annotations

import json

import pytest
from policies.iamkit import found, rules

BLOCK, ASK = "block", "ask"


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

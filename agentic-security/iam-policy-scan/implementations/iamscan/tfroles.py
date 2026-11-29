"""Terraform resources that grant a role: Azure role definitions, Kubernetes bindings, GCP basic roles."""

from __future__ import annotations

from chock_scan import hcl

from iamscan import azure, gcp, k8s
from iamscan.model import BLOCK
from iamscan.walk import Scan, Spot


def plain(value: object) -> object:
    """A literal as the walker reads it: tuples are lists, anything computed is dropped to an empty string."""
    if value is hcl.COMPUTED:
        return ""
    if isinstance(value, tuple):
        return [plain(v) for v in value]
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items()}
    return value


def grant(block: hcl.Block, scan_: Scan) -> None:
    """Judge one block when it is a role definition, a Kubernetes role binding or a GCP IAM binding."""
    kind, name = block.type, block.labels[0] if block.labels else ""
    if kind == "resource" and name == "azurerm_role_definition":
        role_definition(block, scan_)
    elif kind == "resource" and name in k8s.TERRAFORM_BINDINGS:
        k8s_binding(block, scan_)
    elif (kind == "resource" and gcp.TERRAFORM_BINDING.fullmatch(name)) or (kind == "data" and name == gcp.TERRAFORM_POLICY):
        for binding in block.children("binding") if kind == "data" else [block]:
            gcp_binding(binding, scan_)


def role_definition(block: hcl.Block, scan_: Scan) -> None:
    """An azurerm_role_definition with `actions = ["*"]` in a `permissions` block."""
    for permissions in block.children("permissions"):
        actions = permissions.attr("actions")
        if actions and azure.terraform_definition(list(actions.value) if isinstance(actions.value, tuple) else []):
            scan_.add("azure-role-wildcard", BLOCK, [attrs_of(permissions)], Spot(actions.line, "actions", (actions.line,)))


def attrs_of(block: hcl.Block) -> list[object]:
    """What a block says, for an id: its attributes' literal values by key."""
    return [{a.key: plain(a.value) for a in block.attributes}]


def k8s_binding(block: hcl.Block, scan_: Scan) -> None:
    """kubernetes_cluster_role_binding and kubernetes_role_binding whose `role_ref` is cluster-admin."""
    for ref in block.children("role_ref"):
        named = ref.attr("name")
        if named and isinstance(named.value, str) and k8s.names_cluster_admin([named.value]):
            subjects = [attrs_of(b) for b in block.children("subject")]
            scan_.add(
                "k8s-cluster-admin-binding",
                k8s.TERRAFORM_BINDINGS[block.labels[0]],
                [block.labels[0], named.value, subjects],
                Spot(named.line, "cluster-admin", (named.line, block.line)),
            )


def gcp_binding(block: hcl.Block, scan_: Scan) -> None:
    """A resource or `binding` block whose `role` is roles/owner or roles/editor."""
    role = block.attr("role")
    if role and gcp.basic(role.value):
        members = [plain(a.value) for a in block.attributes if a.key in ("member", "members")]
        scan_.add("gcp-basic-role", BLOCK, ["role", role.value, members], Spot(role.line, "role", (role.line, block.line)))

"""Kubernetes RBAC objects: bindings to cluster-admin and rules that name everything."""

from __future__ import annotations

from iamscan.access import entries, literals, strings_of
from iamscan.model import ASK, BLOCK, Located

BINDINGS = {"clusterrolebinding": BLOCK, "rolebinding": ASK}
ROLES = frozenset({"role", "clusterrole"})


#: Terraform's native Kubernetes resources that bind a role, and the tier a cluster-admin binding gets.
TERRAFORM_BINDINGS = {
    "kubernetes_cluster_role_binding": BLOCK,
    "kubernetes_cluster_role_binding_v1": BLOCK,
    "kubernetes_role_binding": ASK,
    "kubernetes_role_binding_v1": ASK,
}


def names_cluster_admin(names: list[str]) -> bool:
    return "cluster-admin" in [n.strip().lower() for n in names]


def _kind(node: dict) -> str:
    return next(iter(strings_of(node, "kind")), "").lower()


def judge(node: dict) -> list[Located]:
    """Findings for one mapping that is a binding or a role; any other mapping makes none."""
    kind = _kind(node)
    if kind in BINDINGS:
        return _binding(node, BINDINGS[kind])
    if kind in ROLES:
        return [hit for rule in _rules(node) for hit in _rule(kind, rule)]
    return []


def _binding(node: dict, tier: str) -> list[Located]:
    refs = [r for r in entries(node, "roleref") if isinstance(r, dict)]
    if any(names_cluster_admin(strings_of(r, "name")) for r in refs):
        return [
            Located(
                "k8s-cluster-admin-binding",
                tier,
                "cluster-admin",
                [_kind(node), refs, entries(node, "subjects")],
                refs[0],
            )
        ]
    return []


def _rules(node: dict) -> list[dict]:
    return [r for group in entries(node, "rules") if isinstance(group, list) for r in group if isinstance(r, dict)]


def _rule(kind: str, rule: dict) -> list[Located]:
    wild = {name: "*" in literals(entries(rule, name)) for name in ("verbs", "resources", "apigroups")}
    if wild["verbs"] or wild["resources"]:
        return [Located("k8s-rbac-wildcard", BLOCK, "verbs" if wild["verbs"] else "resources", [kind, rule], rule)]
    if wild["apigroups"]:
        return [Located("k8s-rbac-wildcard", ASK, "apiGroups", [kind, rule], rule)]
    return []

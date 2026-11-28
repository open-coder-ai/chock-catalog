"""GCP basic roles (owner, editor) bound to a member: policy `bindings:` and Terraform's `google_*_iam_*`."""

from __future__ import annotations

import re

from iamscan.access import entries, literals
from iamscan.model import BLOCK, Located

BASIC_ROLES = frozenset({"roles/owner", "roles/editor"})
#: Terraform resources that bind one role to members: `google_project_iam_member`, `google_folder_iam_binding`, ...
TERRAFORM_BINDING = re.compile(r"google_[a-z0-9_]+_iam_(?:member|binding)")
#: The data source whose `binding` blocks build a policy.
TERRAFORM_POLICY = "google_iam_policy"


def basic(role: object) -> bool:
    """Whether a value is one of the basic roles, written plainly."""
    return any(r.strip() in BASIC_ROLES for r in literals(role))


def judge(node: dict) -> list[Located]:
    """One finding per binding under a `bindings` key whose role is owner or editor."""
    found = []
    for group in entries(node, "bindings"):
        for item in group if isinstance(group, list | tuple) else ():
            if isinstance(item, dict) and basic(entries(item, "role")):
                found.append(Located("gcp-basic-role", BLOCK, "role", ["bindings", item], item))
    return found

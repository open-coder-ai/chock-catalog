"""Walk a parsed document for grants: every mapping is judged, wherever it sits, and JSON in a string is opened."""

from __future__ import annotations

import re
from typing import NamedTuple

from chock_scan import jsonc

from iamscan import aws, azure, gcp, k8s, managed
from iamscan.access import entries, unescaped
from iamscan.model import BLOCK, Finding, Located, signature

MAX_DEPTH = 200
EMBED_DEPTH = 3
#: Keys a finding is placed by in a file that records no lines (JSON): counted in document order.
LOCATABLE = frozenset(
    {
        "action",
        "notaction",
        "principal",
        "resource",
        "notresource",
        "notprincipal",
        "verbs",
        "resources",
        "roledefinitionid",
        "role",
        "actions",
    }
    | managed.ATTACH_KEYS
)
POLICY_KEY = re.compile(
    r'(?i)"(?:Statement|Effect|rules|kind)\\*"'
)  # no leading `.*` or `\\*`: those backtrack quadratically
#: Keys whose repeated occurrence in one mapping hides a value from one of the loaders that read it.
GUARDED_KEYS = frozenset(
    {"effect", "action", "notaction", "resource", "notresource", "principal", "notprincipal", "condition", "statement",
     "kind", "rules", "verbs", "resources", "apigroups", "roleref", "subjects", "properties", "type", "scope"}
)  # fmt: skip


class Spot(NamedTuple):
    """Where a finding is: its line, the key it is about, and every line a waiver beside it may sit on."""

    line: int
    hint: str
    anchors: tuple[int, ...]
    nth: int = -1


class Scan:
    """Findings for one file; `base` is the line a value without its own line is reported at, `span` its extent."""

    def __init__(self, path: str, *, subscription_deployment: bool = False) -> None:
        self.path = path
        self.found: list[Finding] = []
        self.subscription_deployment = subscription_deployment
        self.numbering: dict[int, dict[str, int]] = {}
        self.default_keys: set[int] = set()  # ids of the statements that are AWS's default key-policy grant
        self.variables: dict[str, object] = {}  # Terraform variable name -> its literal default, in this file

    def add(self, rule: str, tier: str, subject: object, spot: Spot) -> None:
        self.found.append(
            Finding(rule, tier, self.path, spot.line, signature(subject), spot.anchors, spot.hint, spot.nth)
        )

    def unreadable(self, why: str, line: int = 1) -> None:
        self.found.append(Finding("iam-unreadable", BLOCK, self.path, line, signature(why), (line,), why=why))

    def duplicate(self, name: str, line: int) -> None:
        if name.lower() in GUARDED_KEYS:
            self.found.append(
                Finding("iam-duplicate-key", BLOCK, self.path, line, signature(name.lower()), (line,), name)
            )

    def walk(
        self, node: object, base: int = 1, span: tuple[int, int] | None = None, depth: int = 0, embed: int = 0
    ) -> None:
        if depth > MAX_DEPTH:
            msg = "nested deeper than the gate reads"
            raise ValueError(msg)
        line = getattr(node, "line", 0) or base
        if isinstance(node, dict):
            self.mark_default_keys(entries(node, "statement"))
            self._mapping(node, line, span)
            for child in node.values():
                self.walk(child, line, span, depth + 1, embed)
        elif isinstance(node, list | tuple):
            for child in node:
                self.walk(child, line, span, depth + 1, embed)
        elif isinstance(node, str):
            self.embedded(node, line, span, embed)

    def mark_default_keys(self, statements: list) -> None:
        """Note which statements of one document are the default key-policy grant (see `aws.default_key_grants`)."""
        flat = [s for group in statements for s in (group if isinstance(group, list | tuple) else [group])]
        self.default_keys.update(id(s) for s in aws.default_key_grants(flat))

    def _anchors(self, *lines: int, span: tuple[int, int] | None) -> tuple[int, ...]:
        return tuple(sorted({*lines, *(range(span[0], span[1] + 1) if span else ())}))

    def _mapping(self, node: dict, line: int, span: tuple[int, int] | None) -> None:
        nth = self.numbering.get(id(node), {})
        for hit in aws.judge(node, default_key=id(node) in self.default_keys):
            at = _hint_line(getattr(node, "keylines", {}), hit.hint, line)
            self.add(
                hit.rule, hit.tier, node, Spot(at, hit.hint, self._anchors(at, line, span=span), nth.get(hit.hint, -1))
            )
        for k8s_hit in k8s.judge(node):
            self._located(k8s_hit, line, span, nth.get(k8s_hit.hint.lower(), -1))
        for hit in (
            *gcp.judge(node),
            *(Located("azure-role-wildcard", BLOCK, "actions", h, h) for h in azure.role_definitions(node)),
        ):
            self._located(hit, line, span, self.numbering.get(id(hit.holder), {}).get(hit.hint, -1))
        if attachment := managed.attached(node):
            hint, subject = attachment
            at = _hint_line(getattr(node, "keylines", {}), hint, line)
            self.add(
                "iam-admin-policy-attached",
                BLOCK,
                subject,
                Spot(at, hint, self._anchors(at, line, span=span), nth.get(hint, -1)),
            )
        if azure.arm_assignment(node, subscription_deployment=self.subscription_deployment):
            self.add(
                "azure-subscription-owner",
                BLOCK,
                node,
                Spot(line, "roleDefinitionId", self._anchors(line, span=span), nth.get("roledefinitionid", -1)),
            )

    def _located(self, hit: Located, line: int, span: tuple[int, int] | None, nth: int) -> None:
        holder = hit.holder
        at = _hint_line(getattr(holder, "keylines", {}), hit.hint, getattr(holder, "line", 0) or line)
        self.add(hit.rule, hit.tier, hit.subject, Spot(at, hit.hint, self._anchors(at, line, span=span), nth))

    def embedded(self, text: str, line: int, span: tuple[int, int] | None, embed: int) -> None:
        """Open JSON held in a string; `embed` counts strings opened inside strings, not how deep the file nests."""
        body = unescaped(text).lstrip()
        if not (body.startswith("{") and POLICY_KEY.search(body)):
            return
        if embed >= EMBED_DEPTH:
            self.unreadable("a JSON policy inside strings inside strings is nested past what the gate opens", line)
            return
        try:
            document = jsonc.loads(text)
        except (jsonc.JsoncError, RecursionError):
            self.unreadable("a JSON policy inside a string cannot be read", line)
            return
        for dup in document.duplicates:
            self.duplicate(str(dup.path[-1]), line)
        self.walk(document.value, line, span, 0, embed + 1)


def number(root: object) -> dict[int, dict[str, int]]:
    """For each mapping, which occurrence in the text each locatable key is: counted key by key in document order."""
    ticks: dict[str, int] = {}
    out: dict[int, dict[str, int]] = {}

    def go(node: object) -> None:
        if isinstance(node, dict):
            mine = {}
            for key, value in node.items():
                name = key.lower() if isinstance(key, str) else ""
                if name in LOCATABLE:
                    mine[name] = ticks[name] = ticks.get(name, -1) + 1
                go(value)
            out[id(node)] = mine
        elif isinstance(node, list | tuple):
            for value in node:
                go(value)

    go(root)
    return out


def _hint_line(keylines: dict, hint: str, fallback: int) -> int:
    """The line of the key a finding is about when the file records lines (YAML), else the mapping's line."""
    for key, at in keylines.items():
        if isinstance(key, str) and key.lower() == hint.lower():
            return at
    return fallback

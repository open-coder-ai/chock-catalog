"""Terraform and OpenTofu: policy documents, `jsonencode` and heredoc policies, and Azure role assignments."""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Iterator

from chock_scan import hcl, jsonc

from iamscan import azure, gcp, k8s, managed
from iamscan.aws import judge
from iamscan.model import BLOCK
from iamscan.walk import Scan, Spot

CALLER_IDENTITY = re.compile(r"\$\{data\.aws_caller_identity\.(\w+)\.account_id\}")
VARIABLE = re.compile(r"\bvar\.(\w+)\b(?![\w.\[(-])")
JSONENCODE = re.compile(r"\bjsonencode\s*\(")
TRY_FACTOR = (
    8  # an expression's calls are parsed for at most this many times its length, so `)))` cannot stall the hook
)
TRY_FLOOR = 10_000
QUOTED_MIN = 2
UNESCAPED_QUOTE = re.compile(r'(?<!\\)(?:\\\\)*"')
QUOTE_ESCAPE = re.compile(r"\\(.)")
HEREDOC = re.compile(r"(?s)<<-?\s*(\w+)[ \t]*\n(.*?)\n[ \t]*\1[ \t]*$")
INTERPOLATION = re.compile(r"\$\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}|%\{[^{}]*\}")
RISKY = re.compile(r"(?i)\b(?:effect|action|principal|statement)\b")
RISKY_KEY = re.compile(r'(?i)"(?:effect|action|principal|statement)"')
QUOTED_LITERAL = re.compile(r'"((?:[^"\\]|\\.)*)"')
POLICY_DOCUMENT = ("aws_iam_policy_document",)
RENAMED = {"actions": "Action", "not_actions": "NotAction", "resources": "Resource", "not_resources": "NotResource"}


def scan_block(root: hcl.Block, scan_: Scan, *, nested: bool = True) -> None:
    """Every grant under a parsed Terraform body: judged where it is written.

    `nested` is False for the JSON syntax, where a value that can be read as blocks is also an attribute of its
    parent: the parent's attributes already hold what the nested blocks repeat.
    """
    blocks = list(hcl.walk(root) if nested else root.blocks)
    scan_.variables = _defaults(blocks)
    scan_.identities = frozenset(
        b.labels[1]
        for b in blocks
        if (b.type, b.labels[:1]) == ("data", ("aws_caller_identity",)) and len(b.labels) == 2 and not b.attr("provider")  # noqa: PLR2004
    )
    for attr in root.attributes:
        _attribute(_resolved(attr, scan_), scan_)
    for block in blocks:
        _block(block, scan_)
        for attr in block.attributes:
            _attribute(_resolved(attr, scan_), scan_)


def _defaults(blocks: list[hcl.Block]) -> dict[str, str]:
    """Each variable of the file with a literal string (or list of strings) default, as the expression's own text."""
    found = {}
    for block in blocks:
        default = block.attr("default") if block.type == "variable" and len(block.labels) == 1 else None
        if default and _strings(default.value):
            found[block.labels[0]] = default.expr.strip()
    return found


def _strings(value: object) -> bool:
    return isinstance(value, str) or (isinstance(value, tuple) and all(isinstance(v, str) for v in value))


def _resolved(attr: hcl.Attribute, scan_: Scan) -> hcl.Attribute:
    """The attribute with each `var.name` that has a literal default in this file read as that default.

    A variable set elsewhere (another file, tfvars, the command line) is unknown, so it stays computed.
    """
    if not scan_.variables or "var." not in attr.expr:
        return attr
    expr = VARIABLE.sub(lambda m: scan_.variables.get(m.group(1), m.group()), attr.expr)
    if expr == attr.expr:
        return attr
    try:
        value = hcl.parse(f"x = {expr}\n").attributes[0].value
    except (hcl.HclError, IndexError):
        return attr
    return dataclasses.replace(attr, expr=expr, value=value)


def _block(block: hcl.Block, scan_: Scan) -> None:
    _attached(block, scan_)
    kind, name = block.type, block.labels[0] if block.labels else ""
    if kind == "data" and name in POLICY_DOCUMENT:
        for child in block.blocks:
            for statement in _statements(child):
                _judge(statement, _statement(statement, scan_), block.line, scan_)
    elif kind == "resource" and name == "azurerm_role_assignment":
        attrs = {a.key: (a.expr, a.value) for a in block.attributes}
        if azure.terraform_assignment(attrs):
            scan_.add("azure-subscription-owner", BLOCK, attrs, Spot(block.line, "role_definition_name", (block.line,)))
    elif kind == "resource" and name == "azurerm_role_definition":
        _role_definition(block, scan_)
    elif kind == "resource" and name in k8s.TERRAFORM_BINDINGS:
        _k8s_binding(block, scan_)
    elif (kind == "resource" and gcp.TERRAFORM_BINDING.fullmatch(name)) or (kind == "data" and name == gcp.TERRAFORM_POLICY):
        for binding in block.children("binding") if kind == "data" else [block]:
            _gcp_binding(binding, scan_)


def _role_definition(block: hcl.Block, scan_: Scan) -> None:
    """An azurerm_role_definition with `actions = ["*"]` in a `permissions` block."""
    for permissions in block.children("permissions"):
        actions = permissions.attr("actions")
        if actions and azure.terraform_definition(list(actions.value) if isinstance(actions.value, tuple) else []):
            scan_.add("azure-role-wildcard", BLOCK, [_attrs_of(permissions)], Spot(actions.line, "actions", (actions.line,)))


def _attrs_of(block: hcl.Block) -> list[object]:
    """What a block says, for an id: its attributes' literal values by key."""
    return [{a.key: _plain(a.value) for a in block.attributes}]


def _k8s_binding(block: hcl.Block, scan_: Scan) -> None:
    """kubernetes_cluster_role_binding and kubernetes_role_binding whose `role_ref` is cluster-admin."""
    for ref in block.children("role_ref"):
        named = ref.attr("name")
        if named and isinstance(named.value, str) and k8s.names_cluster_admin([named.value]):
            subjects = [_attrs_of(b) for b in block.children("subject")]
            scan_.add(
                "k8s-cluster-admin-binding",
                k8s.TERRAFORM_BINDINGS[block.labels[0]],
                [block.labels[0], named.value, subjects],
                Spot(named.line, "cluster-admin", (named.line, block.line)),
            )


def _gcp_binding(block: hcl.Block, scan_: Scan) -> None:
    """A resource or `binding` block whose `role` is roles/owner or roles/editor."""
    role = block.attr("role")
    if role and gcp.basic(role.value):
        members = [_plain(a.value) for a in block.attributes if a.key in ("member", "members")]
        scan_.add("gcp-basic-role", BLOCK, ["role", role.value, members], Spot(role.line, "role", (role.line, block.line)))


def _attached(block: hcl.Block, scan_: Scan) -> None:
    """AdministratorAccess named by an attachment attribute, read from the expression so an interpolated partition counts."""
    for attr in block.attributes:
        if attr.key.lower() in managed.ATTACH_KEYS and any(
            managed.names_admin(s) for s in QUOTED_LITERAL.findall(attr.expr)
        ):
            span = (attr.line, attr.line + attr.expr.count("\n"))
            subject = [attr.key.lower(), block.type, *block.labels]
            scan_.add("iam-admin-policy-attached", BLOCK, subject, Spot(attr.line, attr.key.lower(), span))


def _statements(child: hcl.Block) -> list[hcl.Block]:
    """`statement` blocks, and the `content` of a `dynamic "statement"`, which is read as written."""
    if child.type == "statement":
        return [child]
    if child.type == "dynamic" and child.labels[:1] == ("statement",):
        return [b for b in child.blocks if b.type == "content"]
    return []


def _statement(block: hcl.Block, scan_: Scan) -> dict:
    """A `statement` block as the policy statement it spells; a `var.x` with a literal default in this file is read."""
    attrs = [_resolved(a, scan_) for a in block.attributes]
    statement = {RENAMED[a.key]: _plain(a.value) for a in attrs if a.key in RENAMED}
    statement["Effect"] = next((_plain(a.value) for a in attrs if a.key == "effect"), "Allow")
    for name, label in (("principals", "Principal"), ("not_principals", "NotPrincipal")):
        grouped = [_principal(b, scan_) for b in block.children(name)]
        if grouped:
            statement[label] = {k: v for g in grouped for k, v in g.items()}
    conditions = [c for c in block.children("condition") if all(c.attr(k) for k in ("test", "variable", "values"))]
    if conditions:
        statement["Condition"] = {_text(c, "test"): {_text(c, "variable"): _values(c)} for c in conditions}
    return statement


def _judge(block: hcl.Block, statement: dict, line: int, scan_: Scan) -> None:
    for hit in judge(statement):
        at = next((a.line for a in block.attributes if RENAMED.get(a.key, "").lower() == hit.hint), block.line)
        scan_.add(hit.rule, hit.tier, statement, Spot(at, hit.hint, (at, block.line, line)))


def _principal(block: hcl.Block, scan_: Scan) -> dict:
    ids = block.attr("identifiers")
    return {_text(block, "type") or "AWS": _identifiers(ids, scan_) if ids else []}


def _identifiers(ids: hcl.Attribute, scan_: Scan) -> object:
    """The identifiers as `_plain` reads them, except that a template string is kept as its text: `${...}` and all.

    Only a list of quoted strings is read that way, element by element; anything else computed stays empty.
    """
    value = ids.value
    quoted = QUOTED_LITERAL.findall(ids.expr)
    if isinstance(value, tuple) and len(quoted) == len(value):
        return [_identity(q, scan_) if v is hcl.COMPUTED else _plain(v) for v, q in zip(value, quoted, strict=True)]
    return _plain(value)


def _identity(template: str, scan_: Scan) -> str:
    """A template string with each `data.aws_caller_identity.<name>` the file does not settle marked unverified."""
    return CALLER_IDENTITY.sub(lambda m: m.group() if m.group(1) in scan_.identities else f"${{UNVERIFIED:{m.group(1)}}}", template)


def _text(block: hcl.Block, key: str) -> str:
    attr = block.attr(key)
    return attr.value if attr and isinstance(attr.value, str) else ""


def _values(block: hcl.Block) -> object:
    attr = block.attr("values")
    return _plain(attr.value) if attr else []


def _plain(value: object) -> object:
    """A literal as the walker reads it: tuples are lists, anything computed is dropped to an empty string."""
    if value is hcl.COMPUTED:
        return ""
    if isinstance(value, tuple):
        return [_plain(v) for v in value]
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    return value


def _attribute(attr: hcl.Attribute, scan_: Scan) -> None:
    value = attr.value
    span = (attr.line, attr.line + attr.expr.count("\n"))
    if value is hcl.COMPUTED and (heredoc := HEREDOC.fullmatch(attr.expr.strip())):
        _template_json(heredoc.group(2), attr.line, span, scan_)
        return
    if value is hcl.COMPUTED and (text := _quoted(attr.expr)) is not None:
        _template_json(text, attr.line, span, scan_, strict=False)
    scan_.walk(_plain(value), attr.line, span)
    for inner, argument in _jsonencoded(attr.expr):
        if inner is hcl.COMPUTED and argument.lstrip().startswith(("{", "[")) and RISKY.search(argument):
            scan_.unreadable("a jsonencode policy with a computed key cannot be read", attr.line)
        else:
            scan_.walk(_plain(inner), attr.line, span)


def _quoted(expr: str) -> str | None:
    """The text of an expression that is one quoted string, its escapes undone; None for anything else."""
    text = expr.strip()
    if len(text) < QUOTED_MIN or text[0] != '"' or text[-1] != '"' or UNESCAPED_QUOTE.search(text[1:-1]):
        return None
    return QUOTE_ESCAPE.sub(lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), text[1:-1])


def _jsonencoded(expr: str) -> Iterator[tuple[object, str]]:
    """The value each `jsonencode(...)` in an expression spells, however it is wrapped or nested in another."""
    budget = [TRY_FACTOR * len(expr) + TRY_FLOOR]
    pending = [expr]
    while pending:
        text = pending.pop()
        end = 0
        for call in JSONENCODE.finditer(text):
            if call.start() < end:
                continue
            for close in _closers(text, call.end()):
                budget[0] -= close - call.end()
                if budget[0] < 0:
                    msg = "more jsonencode text than the gate reads in one expression"
                    raise ValueError(msg)
                argument = text[call.end() : close]
                try:
                    inner = hcl.parse(f"x = {argument}\n").attributes[0]
                except (hcl.HclError, IndexError):
                    continue
                end = close
                pending.append(argument)
                yield inner.value, argument
                break


def _closers(expr: str, start: int) -> Iterator[int]:
    """Each `)` after `start` where the parentheses so far balance, then the rest (a `)` may sit in a string)."""
    depth, rest = 0, []
    for at in range(start, len(expr)):
        if expr[at] == "(":
            depth += 1
        elif expr[at] == ")":
            if depth == 0:
                yield at
            else:
                rest.append(at)
            depth -= 1
    yield from rest


def _template_json(body: str, line: int, span: tuple[int, int], scan_: Scan, *, strict: bool = True) -> None:
    """A heredoc that interpolates is computed to the HCL reader; read its JSON with each `${}` made a placeholder."""
    for filler in ("TPL", '"TPL"'):
        text = INTERPOLATION.sub(filler, body)
        try:
            jsonc.loads(text)
        except jsonc.JsoncError:
            continue
        scan_.embedded(text, line, span, 0)
        return
    if strict and body.lstrip().startswith(("{", "[")) and RISKY_KEY.search(body):
        scan_.unreadable("a heredoc policy with interpolation cannot be read", line)

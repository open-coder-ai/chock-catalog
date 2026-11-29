"""AWS policy statements: what an Allow grants, whatever the layout it was written in."""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import NamedTuple

from iamscan.access import entries, key_names, literals, strings_of
from iamscan.model import ASK, BLOCK

STAR = frozenset({"*", "*:*"})
SERVICE_STAR = re.compile(r"(?i)(?:s3|iam|sts|kms|ec2):\*")
ANY_SERVICE_STAR = re.compile(r"(?i)[a-z0-9-]+:\*")
#: An action whose name starts with one of these only reads; on every resource it is how AWS documents most of them.
READ_VERBS = ("get", "list", "describe", "head", "view", "lookup", "search", "batchget", "query", "scan", "select")
#: Writes that are legitimate on `*`: facts about AWS, kept in a dated data file (see its `note`), not in code.
WRITES_ON_ALL = frozenset(
    json.loads((Path(__file__).parent / "data" / "writes_on_all.json").read_text(encoding="utf-8"))["actions"]
)
#: The documented default key-policy statement (see its `note`): facts kept in a dated data file, not in code.
_KEY_POLICY = json.loads((Path(__file__).parent / "data" / "kms_default_key_policy.json").read_text(encoding="utf-8"))
OWN_ROOT = tuple(re.compile(p) for p in _KEY_POLICY["own_principal"])
LITERAL_ROOT = tuple(re.compile(p) for p in _KEY_POLICY["literal_principal"] + _KEY_POLICY["unchecked_principal"])
#: A role ARN whose name part is only wildcards: every role in an account, or in every account.
ALL_ROLES = re.compile(r"(?i)arn:[^:]*:iam::[^:]*:role/[*?/]*")
#: Condition keys that say which service a passed role may be handed to.
PASSED_TO = frozenset({"iam:passedtoservice"})
ASSUME = re.compile(r"(?i)sts:(?:\*|a\w*\*|assumerole\w*)")
ACCOUNT = re.compile(r"(?:arn:[\w-]+:iam::)?\d{12}(?::|$)")
INVERTED = ("notaction", "notresource", "notprincipal")
#: Condition keys that say who may assume a role or reach a resource, so a wildcard principal is not public.
NAMES_THE_CALLER = frozenset(
    {
        "aws:principalorgid", "aws:principalorgpaths", "aws:principalarn", "aws:principalaccount",
        "aws:sourceaccount", "aws:sourcearn", "aws:sourceorgid", "aws:sourceorgpaths", "sts:externalid",
        "kms:calleraccount", "s3:dataaccesspointaccount", "aws:principalservicename", "aws:resourceaccount",
        "aws:resourceorgid",
    }
)  # fmt: skip
#: Keys that narrow who can reach a resource by where they come from, which suffices for a resource policy.
NAMES_THE_NETWORK = frozenset({"aws:sourcevpce", "aws:sourcevpc", "aws:sourceip", "aws:vpcsourceip"})
#: Operators that say "equal to this": a negated, Null or Bool operator narrows nothing about who the caller is.
POSITIVE_OPERATORS = frozenset(
    {"stringequals", "stringequalsignorecase", "stringlike", "arnequals", "arnlike", "ipaddress"}
)
EVERYONE = frozenset({"*", "0.0.0.0/0", "::/0"})
IP_KEYS = frozenset({"aws:sourceip", "aws:vpcsourceip"})
#: Keys whose value is an ARN or an account id: a wildcard there must not stand where the account goes.
ARN_KEYS = frozenset({"aws:principalarn", "aws:sourcearn"})
ACCOUNT_KEYS = frozenset(
    {
        "aws:principalaccount",
        "aws:sourceaccount",
        "kms:calleraccount",
        "s3:dataaccesspointaccount",
        "aws:resourceaccount",
    }
)
ARN_PARTS = 6  # arn:partition:service:region:account:resource
MIN_LITERAL = 3  # a value with fewer letters or digits than this ("o-*", "arn:*") names no one


class Hit(NamedTuple):
    rule: str
    tier: str
    hint: str  # the key to look for when the file carries no line numbers


def is_deny(statement: dict) -> bool:
    """True only when every Effect the statement gives, in any key case, is Deny."""
    effects = entries(statement, "effect")
    return bool(effects) and all(isinstance(e, str) and e.strip().lower() == "deny" for e in effects)


def is_statement(node: dict) -> bool:
    return bool(entries(node, "effect"))


def _principal_text(value: object) -> str | None:
    """The text a principal is matched by: a string as written, a CloudFormation `Fn::Sub` or `Fn::Join` as its text."""
    if isinstance(value, str):
        return None if getattr(value, "ref", False) else value.strip()
    if not isinstance(value, dict) or len(value) != 1:
        return None
    ((name, arg),) = value.items()
    if str(name).lower() == "fn::sub":
        if not isinstance(arg, list | tuple):
            return _principal_text(arg)
        text = _principal_text(arg[0]) if arg else None
        variables = arg[1] if len(arg) == 2 and isinstance(arg[1], dict) else {}  # noqa: PLR2004
        for key, given in variables.items():  # a variable the map sets is the map's, not the stack's
            text = text.replace(f"${{{key}}}", given if isinstance(given, str) else "${?}") if text else text
        return text
    if str(name).lower() == "fn::join" and isinstance(arg, list | tuple) and len(arg) == 2 and isinstance(arg[1], list | tuple):  # noqa: PLR2004
        parts = [f"${{{p['Ref']}}}" if isinstance(p, dict) and set(p) == {"Ref"} else _principal_text(p) for p in arg[1]]
        return None if None in parts or not isinstance(arg[0], str) else arg[0].join(parts)
    return None


def _key_root(statement: dict) -> str | None:
    """`own` for AWS's default key-policy grant to the document's own account root, `literal` for the same grant to an id.

    The shape is an Allow of `kms:*` on `*` to one account root, with no Condition and no inverted key; the
    account is own only when a construct says so (the data file's patterns), never by a literal id.
    """
    if not is_statement(statement) or entries(statement, "condition") or any(k.lower() in INVERTED for k in statement):
        return None
    wanted = {"effect": "allow", "action": _KEY_POLICY["action"], "resource": _KEY_POLICY["resource"]}
    if any([s.lower() for s in strings_of(statement, name)] != [want] for name, want in wanted.items()):
        return None
    principals = entries(statement, "principal")
    if len(principals) != 1 or not isinstance(principals[0], dict) or len(principals[0]) != 1:
        return None
    ((key, value),) = principals[0].items()
    one = value[0] if isinstance(value, list | tuple) and len(value) == 1 else value
    text = _principal_text(one)
    if str(key).lower() != "aws" or text is None:
        return None
    if any(r.fullmatch(text) for r in OWN_ROOT):
        return "own"
    return "literal" if any(r.fullmatch(text) for r in LITERAL_ROOT) else None


def judge(statement: dict) -> list[Hit]:
    """The broad grants one statement makes; a Deny, a statement with no Effect and the own-account key grant make none."""
    if not is_statement(statement) or is_deny(statement):
        return []
    root = _key_root(statement)
    if root:
        return [] if root == "own" else [Hit("kms-key-root-literal", ASK, "principal")]
    hits = [Hit("iam-allow-inverted", BLOCK, name) for name in INVERTED if any(k.lower() == name for k in statement)]
    return [*hits, *_actions(statement), *_principals(statement)]


def _all_resources(statement: dict) -> bool:
    return "*" in strings_of(statement, "resource")


def _actions(statement: dict) -> list[Hit]:
    actions = strings_of(statement, "action")
    everywhere = _all_resources(statement)
    tier = BLOCK if everywhere else ASK
    if any(a in STAR for a in actions):
        return [Hit("iam-admin-grant" if everywhere else "iam-action-wildcard", tier, "action")]
    if any(SERVICE_STAR.fullmatch(a) for a in actions):
        return [Hit("iam-service-wildcard", tier, "action")]
    if everywhere and any(ANY_SERVICE_STAR.fullmatch(a) for a in actions):
        return [Hit("iam-service-wildcard", BLOCK, "action")]
    passes = [a for a in actions if _matches(a, "iam:passrole")]
    if passes and _all_roles(statement) and not _restricts(statement, PASSED_TO):
        return [Hit("iam-passrole-all-resources", BLOCK, "action")]
    if everywhere and any(_writes(a) for a in actions if a not in passes):
        return [Hit("iam-write-all-resources", ASK, "action")]
    return []


def _all_roles(statement: dict) -> bool:
    """Whether the resource is `*` or a role ARN that is only wildcards after `role/`: every role PassRole could hand over."""
    return _all_resources(statement) or any(ALL_ROLES.fullmatch(r) for r in strings_of(statement, "resource"))


def _matches(pattern: str, name: str) -> bool:
    """Whether an action pattern (`*` and `?` wildcards, any case) covers a literal action name."""
    return re.fullmatch(re.escape(pattern.lower()).replace(r"\*", ".*").replace(r"\?", "."), name) is not None


def _writes(action: str) -> bool:
    """Whether an action `service:Verb` may change something: no read verb, and AWS does not allow it only on `*`."""
    name = action.lower()
    service, colon, verb = name.partition(":")
    return bool(service and colon and verb) and name not in WRITES_ON_ALL and not verb.startswith(READ_VERBS)


def _wildcard_principal(principal: object) -> bool:
    if isinstance(principal, str):
        return principal.strip() == "*"
    if isinstance(principal, dict):
        return any(_wildcard_principal(v) for v in principal.values())
    if isinstance(principal, list | tuple):
        return any(_wildcard_principal(v) for v in principal)
    return False


def _foreign_account(principal: object) -> bool:
    if not isinstance(principal, dict):
        return False
    aws = [v for k, v in principal.items() if str(k).lower() == "aws"]
    return any(ACCOUNT.match(s.strip()) for s in literals(aws))


def _condition_keys(statement: dict) -> set[str] | None:
    """The condition keys the statement names, or None when it has no Condition (an empty one is none)."""
    present = [c for c in entries(statement, "condition") if c]
    return {k for c in present for k in key_names(c)} if present else None


def _acceptable(key: str, value: object) -> bool:
    """Whether a condition value narrows the caller: unknown (a reference) counts, only a literal everyone does not."""
    raw = value if isinstance(value, list | tuple) else [value]
    if not raw or any(not isinstance(v, str) or getattr(v, "ref", False) or not v.strip() for v in raw):
        return bool(raw)
    return all(_narrow(key, v.strip()) for v in raw)


def _narrow(key: str, value: str) -> bool:
    if key in IP_KEYS:
        try:
            return ipaddress.ip_network(value, strict=False).prefixlen > 0
        except ValueError:
            return False
    if value in EVERYONE:
        return False
    return not {"*", "?"} & set(value) or _pattern_narrows(key, value)


def _pattern_narrows(key: str, value: str) -> bool:
    """Whether a value with wildcards still names someone: an account key takes none, an ARN must fix its account."""
    if key in ACCOUNT_KEYS:
        return False
    if key in ARN_KEYS:
        return _arn_names_account(value)
    named = value.lower().replace("arn", "").replace("aws", "")
    return sum(c.isalnum() for c in named) >= MIN_LITERAL


def _arn_names_account(value: str) -> bool:
    """Whether an ARN pattern fixes the account (an S3 ARN has none): `arn:aws:iam::*:role/*` is every account."""
    parts = value.split(":", ARN_PARTS - 1)
    if len(parts) < ARN_PARTS:
        return False
    account = parts[4]
    if not account:
        return parts[2].lower() == "s3" and sum(c.isalnum() for c in parts[5]) >= MIN_LITERAL
    return not {"*", "?"} & set(account)


def _restricts(statement: dict, keys: frozenset[str]) -> bool:
    """Whether a Condition really narrows the caller: a positive operator that fails for a missing key, one of `keys`,
    and a value that is not everyone."""
    for condition in entries(statement, "condition"):
        for operator, body in condition.items() if isinstance(condition, dict) else ():
            name = str(operator).lower()
            if name.startswith("forallvalues:") or name.endswith("ifexists"):
                continue
            if name.rsplit(":", 1)[-1] not in POSITIVE_OPERATORS or not isinstance(body, dict):
                continue
            if any(str(k).lower() in keys and _acceptable(str(k).lower(), v) for k, v in body.items()):
                return True
    return False


def _proves(statement: dict) -> bool:
    """Whether the Condition makes a cross-account caller prove something: an external id, or MFA."""
    if _restricts(statement, frozenset({"sts:externalid"})):
        return True
    for condition in entries(statement, "condition"):
        for operator, body in condition.items() if isinstance(condition, dict) else ():
            name = str(operator).lower().rsplit(":", 1)[-1]
            for key, value in body.items() if isinstance(body, dict) else ():
                mfa = str(key).lower()
                if (
                    mfa == "aws:multifactorauthpresent" and name == "bool" and "true" in map(str.lower, literals(value))
                ) or (mfa == "aws:multifactorauthage" and name.startswith("numeric")):
                    return True
    return False


def _principals(statement: dict) -> list[Hit]:
    principals = entries(statement, "principal")
    if not principals:
        return []
    keys = _condition_keys(statement)
    assume = any(ASSUME.fullmatch(a) or a in STAR for a in strings_of(statement, "action"))
    if any(_wildcard_principal(p) for p in principals):
        names = NAMES_THE_CALLER if assume else NAMES_THE_CALLER | NAMES_THE_NETWORK
        if keys is None or not _restricts(statement, names):
            return [Hit("iam-trust-wildcard" if assume else "iam-principal-wildcard", BLOCK, "principal")]
        return []
    if assume and any(_foreign_account(p) for p in principals) and not _proves(statement):
        return [Hit("iam-trust-cross-account", ASK, "principal")]
    return []

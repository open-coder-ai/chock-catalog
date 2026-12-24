#!/usr/bin/env python3
"""plugins/membership.yaml names every policy folder exactly once: in one of three plugins, or in `none` with a reason.

python tools/check_membership.py     # what CI runs, through its test

A member of `chock` says `recommended` and may name the `chock` member it is `until_merged_into`; a member of
`chock-guidance` has no gate that blocks or asks. Each member's label, and a guidance member's gate (none or warn), are
read from its own manifest, never from the file. `guidance_groups` puts each `chock-guidance` member in one named group.
"""

from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path

import yaml
from trees import ROOT, policy_dirs

MEMBERSHIP = "plugins/membership.yaml"
CHOCK, GUIDANCE, SCANNERS, NONE = "chock", "chock-guidance", "chock-scanners", "none"
PLUGINS = (CHOCK, GUIDANCE, SCANNERS)
#: The keys an entry of each list may carry.
KEYS = {
    CHOCK: {"id", "recommended", "until_merged_into"},
    GUIDANCE: {"id"},
    SCANNERS: {"id"},
    NONE: {"id", "reason"},
}
REASONS = ("parked", "client-setting", "retired")
LABELS = ("production", "draft")
GROUPS = "guidance_groups"
GROUP_KEYS = {"name", "description", "ids"}
SKILL_NAME = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")
NAME_MAX, DESCRIPTION_MAX = 64, 1024


def _manifests(root: Path) -> dict[str, dict]:
    return {p.name: yaml.safe_load((p / "manifest.yaml").read_text(encoding="utf-8")) for p in policy_dirs(root)}


def _label(manifest: dict) -> object:
    return (manifest.get("lifecycle") or {}).get("status")


def _gate(manifest: dict) -> str | None:
    """`none` or `warn`, or None for anything else a hook or gate could be: advice may only warn."""
    if "hook" not in manifest and "gate" not in manifest:
        return "none"
    hook = manifest.get("hook")
    if "gate" in manifest or not isinstance(hook, dict) or set(hook) != {"gate"}:
        return None
    gate = hook["gate"]
    return "warn" if isinstance(gate, dict) and gate.get("action") == "warn" else None


def _entries(doc: dict) -> tuple[dict[str, list[dict]], list[str]]:
    """Each list's well-formed entries, and what is wrong with the file's shape."""
    out: list[str] = [f"unknown top-level key: {k}" for k in doc if k not in {"schema", GROUPS, *KEYS}]
    if doc.get("schema") != 1:
        out.append("schema must be 1")
    lists: dict[str, list[dict]] = {}
    for name, keys in KEYS.items():
        value = doc.get(name)
        if not isinstance(value, list):
            out.append(f"{name}: must be a list")
            value = []
        lists[name] = []
        for entry in value:
            if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
                out.append(f"{name}: an entry must be a mapping with an id: {entry!r}")
                continue
            lists[name].append(entry)
            out += [f"{name}: {entry['id']}: unknown key {k}" for k in entry if k not in keys and k != "recommended"]
    return lists, out


def _member_problems(name: str, entry: dict, chock: set[str], manifest: dict) -> list[str]:
    where = f"{name}: {entry['id']}"
    out: list[str] = []
    if name == NONE:
        if entry.get("reason") not in REASONS:
            out.append(f"{where}: unknown reason {entry.get('reason')!r} (one of {', '.join(REASONS)})")
    elif _label(manifest) not in LABELS:
        out.append(f"{where}: its manifest status is {_label(manifest)!r}, not {' or '.join(LABELS)}")
    if name == CHOCK:
        if not isinstance(entry.get("recommended"), bool):
            out.append(f"{where}: recommended must be true or false")
        target = entry.get("until_merged_into")
        if "until_merged_into" in entry and (target == entry["id"] or target not in chock):
            out.append(f"{where}: until_merged_into names {target!r}, not another chock member")
    elif "recommended" in entry:
        out.append(f"{where}: recommended is only for a chock member")
    if name == GUIDANCE and _gate(manifest) is None:
        out.append(f"{where}: advice may only warn, and this has a hook or gate that is not a warn gate")
    return out


def _group_problems(groups: object, guidance: list[str]) -> list[str]:
    """Each guidance member is in exactly one group, and each group can be a skill."""
    if not isinstance(groups, list):
        return [f"{GROUPS}: must be a list"]
    out: list[str] = []
    names: Counter[str] = Counter()
    grouped: Counter[str] = Counter()
    for group in groups:
        if not isinstance(group, dict) or set(group) != GROUP_KEYS:
            out.append(f"{GROUPS}: a group must be a mapping of name, description and ids: {group!r}")
            continue
        name, description, ids = group["name"], group["description"], group["ids"]
        if isinstance(name, str) and len(name) <= NAME_MAX and SKILL_NAME.fullmatch(name):
            names[name] += 1
        else:
            out.append(
                f"{GROUPS}: {name!r}: not a skill name"
                f" (lower-case letters, digits and single hyphens, at most {NAME_MAX})"
            )
        if not (isinstance(description, str) and description.strip() and len(description) <= DESCRIPTION_MAX):
            out.append(f"{GROUPS}: {name}: description must be 1 to {DESCRIPTION_MAX} characters")
        if isinstance(ids, list) and all(isinstance(pid, str) for pid in ids):
            grouped.update(ids)
        else:
            out.append(f"{GROUPS}: {name}: ids must be a list of policy ids")
    out += [f"{GROUPS}: {name}: the name is used {count} times" for name, count in names.items() if count > 1]
    out += [f"{pid}: in no guidance group" for pid in guidance if pid not in grouped]
    out += [f"{pid}: in {count} guidance groups" for pid, count in grouped.items() if count > 1]
    out += [f"{pid}: in a guidance group, but not a {GUIDANCE} member" for pid in grouped if pid not in guidance]
    return out


def problems(root: Path = ROOT) -> list[str]:
    """Everything wrong with the membership file against the policy folders of `root`."""
    doc = yaml.safe_load((root / MEMBERSHIP).read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        return [f"{MEMBERSHIP}: must be a mapping"]
    lists, out = _entries(doc)
    manifests = _manifests(root)
    listed = Counter(e["id"] for entries in lists.values() for e in entries)
    out += [f"{pid}: a policy folder missing from the file" for pid in manifests if pid not in listed]
    out += [f"{pid}: listed {count} times" for pid, count in listed.items() if count > 1]
    out += [f"{pid}: unknown id, no policy folder has it" for pid in listed if pid not in manifests]
    out += _group_problems(doc.get(GROUPS), [e["id"] for e in lists[GUIDANCE]])
    chock = {e["id"] for e in lists[CHOCK]}
    for name, entries in lists.items():
        for entry in entries:
            if entry["id"] in manifests:
                out += _member_problems(name, entry, chock, manifests[entry["id"]])
    return out


def table(root: Path = ROOT) -> str:
    """One row per member, then per plugin the counts and the recommended drafts. Needs a file with no problems."""
    doc = yaml.safe_load((root / MEMBERSHIP).read_text(encoding="utf-8"))
    manifests = _manifests(root)
    labels = {pid: _label(m) for pid, m in manifests.items()}
    gates = {e["id"]: _gate(manifests[e["id"]]) for e in doc[GUIDANCE]}
    rows = ["| plugin | policy | label | recommended | gate |", "|---|---|---|---|---|"]
    totals = ["| plugin | members | production | draft | recommended drafts |", "|---|---|---|---|---|"]
    for name in PLUGINS:
        counts = Counter(labels[e["id"]] for e in doc[name])
        drafts = [e["id"] for e in doc[name] if e.get("recommended") and labels[e["id"]] == "draft"]
        for e in doc[name]:
            cells = [name, e["id"], labels[e["id"]], "yes" if e.get("recommended") else "", gates.get(e["id"], "")]
            rows.append("| " + " | ".join(cells) + " |")
        cells = [name, len(doc[name]), counts["production"], counts["draft"], ", ".join(drafts) or "none"]
        totals.append("| " + " | ".join(map(str, cells)) + " |")
    return "\n".join([*rows, "", *totals])


def main(root: Path = ROOT) -> int:
    """Print the table, or every problem and exit 1."""
    if found := problems(root):
        print(f"{MEMBERSHIP} is wrong:")
        print("\n".join("  " + p for p in found))
        return 1
    print(table(root))
    return 0


if __name__ == "__main__":
    sys.exit(main())

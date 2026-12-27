"""Per-client label wording derived from agentseam's data and the manifests, never typed per policy."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import NamedTuple

from agentseam import matrix
from agentseam.matrix_evidence import claim_basis
from agentseam.matrix_terms import CLAIM_FAIL_MODE
from agentseam.vendor_config import VENDOR_CONFIG
from check_registry import load_yaml
from chock import vendors
from chock.gate.runtime_bundle import pre_tool_can_ask
from chock.plugin import bundle_grade

#: Said by a policy whose declared enforcement no plugin hook carries (a git hook or CI gate, or a
#: `tool_call` warn): the plugin ships its skill text and nothing else.
TEXT_ONLY_SAYS = (
    "text only in a plugin. Nothing in the plugin stops a violation."
    " The plugin does not carry the enforcement the manifest declares"
)
#: Policies whose shipped data tables age inside an installed plugin (BV-1 section 5.3): the label
#: states the oldest table's `as_of`. Which policies is a catalog decision; the date is read from the tables.
DATED_DATA = ("compromised-package-ioc", "verify-mcp-allowlist")
DATED_SAYS = "data as of {as_of}. An installed plugin does not update it. Re-run the install to update it"
#: Command guards that only ever ask (exit 3), never refuse, and let a call through where the engine sets
#: CHOCK_CAN_ASK=0: a catalog decision, since the engine grades every guard as refusing.
#: tests/build_tools/test_registry_labels.py holds each to a guard with no refusing exit.
ASK_ONLY_GUARDS = ("ask-credential-switching", "ask-uncommitted-deletes")
GUARD_ASKS = "asks before a matched shell command runs"
GUARD_NOT_ENFORCED = "not enforced (this client cannot prompt before a shell command)"
#: Added where the matrix records a pre-tool hook that lets the call through on an error, on every
#: client whose cell says so; how that was established follows, by the basis of the fail-mode claim.
FAIL_OPEN_SAYS = ". If the hook errors, the action goes through"
FAIL_OPEN_BASIS = {
    matrix.BASIS_LIVE: " (measured)",
    matrix.BASIS_LIVE_PARTIAL: " (not seen in a live run; the vendor's row is only partly live-run)",
    "vendor-source": " (vendor source only, not seen in a live run)",
    "vendor-docs": " (vendor docs only, not seen in a live run)",
}
CANNOT = "because this client cannot prompt there"
CANNOT_SHELL = "because this client cannot prompt before a shell command"
#: The engine's own words for a refusing guard (chock.plugin.bundle_grade); a test pins them.
GUARD_SAYS = "refuses a matched shell command before it runs"
#: Where the engine's asking gate text starts, after any guard text: joined with "; " (before VOICE-3a) or ". ".
GATE_ASKS = re.compile(r"(?:^|; |\. )[Aa]sks ")
#: At turn end nobody can be asked, so the engine turns every ask into a warning, whatever the gate's kind.
#: Keyed by whether the client's hook shows that warning (tests/build_tools/test_label_turn_end.py runs each).
TURN_END = {True: "warns at turn end", False: "shows nothing at turn end"}
#: The clients whose turn-end warning the engine sends (chock.gate.runtime_bundle, `_STOP_WARN_AGENTS`).
TURN_END_SHOWN = {
    "claude_code": TURN_END[True],
    "codex_cli": TURN_END[True],
    "vscode_copilot": f"{TURN_END[True]} in VS Code (Copilot CLI: not seen in a live run)",
}
#: An asking gate wired at the write and at turn end, keyed by whether the client honours an ask at the write.
ASK_TAILS = {
    True: "asks on an agent's file writes. It {end}",
    False: f"refuses an agent's file writes, {CANNOT}. It {{end}}",
}
#: An asking gate wired at turn end only.
ASK_STOP_ONLY = "checks at turn end only, not a file write when it happens. It {end}"
#: One bundle read by two products that spell the wired event differently, one able to prompt and one not.
GUARD_SPLIT = {
    "vscode_copilot": f"{GUARD_ASKS} in VS Code. Not enforced in Copilot CLI, because it cannot prompt there",
}
#: A blocking gate with cases it answers ask (the description's "asks"), keyed like ASK_TAILS: the ask
#: degrades to a refusal at a write the client cannot prompt at, and to a warning at turn end.
MIXED_SAYS = "where its description says it asks, it"
MIXED_TAILS = {
    True: f"{MIXED_SAYS} asks at the write and {{end}}",
    False: f"{MIXED_SAYS} refuses at the write, {CANNOT}, and {{end}}",
}
MIXED_STOP_ONLY = f"{MIXED_SAYS} {{end}}"
#: A refusing guard with cases it answers ask, by CHOCK_CAN_ASK at the events it is wired at.
GUARD_MIXED = {True: f"{MIXED_SAYS} asks", False: f"{MIXED_SAYS} refuses, {CANNOT_SHELL}"}
GUARD_MIXED_SPLIT = {
    "vscode_copilot": f"{MIXED_SAYS} asks in VS Code and refuses in Copilot CLI, because it cannot prompt there",
}


class Asks(NamedTuple):
    """Which of a policy's units have an executed eval case they answer with ask."""

    gate: bool
    guard: bool


def status_label(manifest: dict) -> dict | None:
    """A badge for a deprecated policy, naming what replaced it; draft and production show none (BV-C3)."""
    lifecycle = manifest.get("lifecycle") or {}
    if lifecycle.get("status") != "deprecated":
        return None
    says = "deprecated" + (f": use {lifecycle['replacement_id']}" if lifecycle.get("replacement_id") else "")
    says += f" (since {str(lifecycle['deprecated_at'])[:10]})" if lifecycle.get("deprecated_at") else ""
    return {"keyword": "deprecated", "says": says}


def data_label(policy_dir: Path) -> dict | None:
    """The oldest `as_of` among a dated-data policy's tables, with what re-running the install does."""
    manifest = load_yaml((policy_dir / "manifest.yaml").read_text(encoding="utf-8"))
    if manifest["id"] not in DATED_DATA:
        return None
    dates = []
    for table in sorted((policy_dir / "implementations").rglob("data/*.json")):
        as_of = json.loads(table.read_text(encoding="utf-8")).get("as_of")
        if as_of:
            dates.append(str(as_of))
    if not dates:
        sys.exit(f"{manifest['id']}: DATED_DATA lists it but no table has an as_of")
    return {"as_of": min(dates), "says": DATED_SAYS.format(as_of=min(dates))}


def fail_open_basis(agent: str) -> str | None:
    """The basis of the matrix's fail-mode claim for a fail-open pre-tool hook, else None.

    agentseam's own rule resolves it: a partly live-run row backs only the events it observed, and
    an unobserved one falls back to what the rest of the row rests on.
    """
    if matrix.capability(agent, "pre_tool")["fail_mode"] != matrix.FAIL_OPEN:
        return None
    return str(claim_basis(matrix.MATRIX[agent], "pre_tool", CLAIM_FAIL_MODE) or matrix.basis(agent))


def fail_open_qualifier(agent: str) -> str:
    """What to add where the matrix records a fail-open pre-tool hook, and how that was established."""
    basis = fail_open_basis(agent)
    if basis is None:
        return ""
    if basis not in FAIL_OPEN_BASIS:
        sys.exit(f"{agent}: the fail-mode basis {basis!r} has no label wording; add it to FAIL_OPEN_BASIS")
    return FAIL_OPEN_SAYS + FAIL_OPEN_BASIS[basis]


def asks_in_evals(policy_dir: Path, gate_text: str | None) -> Asks:
    """Which units the executed eval cases prove answer ask: a `command` case drives the guard, any other the gate.

    An `action: ask` gate asks by design and honest_asks already words it, so its gate half counts as none.
    """
    suite = policy_dir / "evals" / "suite.yaml"
    if not suite.is_file():
        return Asks(gate=False, guard=False)
    loaded = load_yaml(suite.read_text(encoding="utf-8")) or {}
    block = loaded.get("suite") or loaded.get("eval_suite") or {}
    runs = [c["execute"] for c in block.get("cases") or block.get("test_cases") or [] if c.get("execute")]
    asked = [run for run in runs if run.get("expect") == "ask"]
    action = str((json.loads(gate_text) if gate_text else {}).get("action") or "block")
    gate = action == "block" and any("command" not in run for run in asked)
    return Asks(gate, any("command" in run for run in asked))


class Hooks(NamedTuple):
    """A package's hooks file and `read(path inside the package)`, which the engine needs to see folded members."""

    text: str
    read: bundle_grade.Reader | None = None

    def doc(self) -> object:
        return json.loads(self.text)


def package_reader(package: Path) -> bundle_grade.Reader:
    """The engine's `read=`: a file's text for a path inside the built package, None where it holds none."""

    def read(rel: str) -> str | None:
        path = package / rel
        inside = path.resolve().is_relative_to(package.resolve())
        return path.read_text(encoding="utf-8") if inside and path.is_file() else None

    return read


def _honours(agent: str, event: str) -> bool:
    """Whether the client honours an ask at `event` (agentseam `verdicts.gates`)."""
    return bool(VENDOR_CONFIG[agent]["verdicts"]["gates"].get(event, {}).get("honours_escalate"))


def _turn_end(agent: str) -> str:
    return TURN_END_SHOWN.get(agent, TURN_END[False])


def honest_asks(grade: int, says: str, hooks: Hooks, agent: str) -> tuple[int, str]:
    """Regrade an asking gate by what each wired event does with the ask.

    At a write, a client that cannot prompt (agentseam `verdicts.gates`) gets a block, so the label says
    "refuses". At turn end the engine only ever warns, and a client without that channel shows nothing.
    """
    if grade != bundle_grade.ASKS:
        return grade, says
    pre_tool = vendors.pre_tool_event(agent)
    writes = pre_tool in bundle_grade.events_for(hooks.doc(), "--gate", hooks.read)
    # A guard's half comes first: the engine joins it with "; " (before VOICE-3a) or ". ".
    guard = says[: GATE_ASKS.search(says).start()]
    end = _turn_end(agent)
    if writes:
        tail = ASK_TAILS[_honours(agent, pre_tool)].format(end=end)
        grade = grade if _honours(agent, pre_tool) else bundle_grade.BLOCKS
    else:
        tail = ASK_STOP_ONLY.format(end=end)
        unguarded = bundle_grade.WARNS if agent in TURN_END_SHOWN else bundle_grade.ADVISORY
        grade = bundle_grade.BLOCKS if guard else unguarded
    return grade, f"{guard}. {_sentence(tail)}" if guard else tail


def guard_can_ask(hooks: Hooks, agent: str) -> set[bool]:
    """CHOCK_CAN_ASK at each event a guard is wired at, from the engine's own map (agentseam `verdicts.gates`).

    Every spelling of a wired event counts (Copilot: VS Code's PreToolUse, Copilot CLI's preToolUse); an
    event the map does not list gets 0, as the engine passes.
    """
    can_ask = pre_tool_can_ask(agent)
    values: set[bool] = set()
    for event in bundle_grade.events_for(hooks.doc(), "--guard", hooks.read):
        values |= {v for name, v in can_ask.items() if name.lower() == event.lower()} or {False}
    return values


def _by_can_ask(hooks: Hooks, agent: str, whole: dict[bool, str], split: tuple[str, dict[str, str]]) -> str:
    """A guard's wording by CHOCK_CAN_ASK at its wired events: one answer, or a two-product client's named split."""
    values = guard_can_ask(hooks, agent)
    if len(values) == 1:
        return whole[True in values]
    name, wording = split
    if agent not in wording:
        sys.exit(f"{agent} prompts at some spellings of its wired event only; add {name} wording")
    return wording[agent]


def honest_guard(policy_id: str, grade: int, says: str, hooks: Hooks, agent: str) -> tuple[int, str]:
    """An ask-only guard's label: it asks where the client prompts at the wired event, and is not enforced elsewhere."""
    if policy_id not in ASK_ONLY_GUARDS or grade != bundle_grade.BLOCKS:
        return grade, says
    whole = {True: GUARD_ASKS, False: GUARD_NOT_ENFORCED}
    said = _by_can_ask(hooks, agent, whole, ("GUARD_SPLIT", GUARD_SPLIT))
    return (bundle_grade.ADVISORY if said == GUARD_NOT_ENFORCED else bundle_grade.ASKS), said


def _sentence(text: str) -> str:
    return text[:1].upper() + text[1:]


def _halves(says: str) -> tuple[str, str]:
    """(the engine's guard text, the gate text after it), either empty when the package has no such unit."""
    if not says.startswith(GUARD_SAYS):
        return "", says
    return GUARD_SAYS, says[len(GUARD_SAYS) :].removeprefix("; ").removeprefix(". ")


def _mixed_gate(hooks: Hooks, agent: str) -> str:
    pre_tool = vendors.pre_tool_event(agent)
    if pre_tool in bundle_grade.events_for(hooks.doc(), "--gate", hooks.read):
        return MIXED_TAILS[_honours(agent, pre_tool)].format(end=_turn_end(agent))
    return MIXED_STOP_ONLY.format(end=_turn_end(agent))


def honest_mixed(grade: int, says: str, hooks: Hooks, agent: str, asks: Asks) -> tuple[int, str]:
    """Say what a blocking unit's ask cases do on this client: ask where it prompts, refuse where it cannot.

    The grade stays, since the unit refuses its block cases everywhere. Only the sentence the description's
    "asks" rests on changes, so a client that cannot prompt reads "refuses" there (catalog review M1).
    """
    if grade in (bundle_grade.ADVISORY, bundle_grade.WARNS):
        return grade, says
    guard, gate = _halves(says)
    split = ("GUARD_MIXED_SPLIT", GUARD_MIXED_SPLIT)
    guard_tail = _by_can_ask(hooks, agent, GUARD_MIXED, split) if guard and asks.guard else ""
    gate_tail = _mixed_gate(hooks, agent) if gate and asks.gate else ""
    if not (guard_tail or gate_tail):
        return grade, says
    guard = f"{guard}. {_sentence(guard_tail)}" if guard_tail else guard
    gate = f"{gate}. {_sentence(gate_tail)}" if gate_tail else gate
    return grade, f"{guard}. {_sentence(gate)}" if guard and gate else guard or gate

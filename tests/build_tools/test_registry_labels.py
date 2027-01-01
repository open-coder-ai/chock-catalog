"""registry.yaml's labels are derived from agentseam's data and the manifests, and never overclaim."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import check_registry
import pytest
import yaml
from agentseam import packaging
from agentseam.vendor_config import VENDOR_CONFIG
from chock import vendors
from chock.plugin import bundle_build, bundle_grade
from label_honesty import (
    ASK_ONLY_GUARDS,
    GUARD_ASKS,
    GUARD_NOT_ENFORCED,
    GUARD_SPLIT,
    Hooks,
    fail_open_qualifier,
    guard_can_ask,
    honest_asks,
    honest_guard,
    package_reader,
    status_label,
)
from mechanism import NONE, classify
from trees import ROOT, policy_dirs

ROWS = {p["id"]: p for p in yaml.safe_load((ROOT / "registry.yaml").read_text(encoding="utf-8"))["policies"]}
CLIENTS = (
    ("claude-code", "claude"),
    ("cursor", "cursor"),
    ("codex", "codex"),
    ("copilot", "copilot"),
    ("devin", "devin"),
)
DRAFT = re.compile(r"\bdraft\b", re.IGNORECASE)


def _manifest(pid: str) -> dict:
    return yaml.safe_load((ROOT / ROWS[pid]["path"] / "manifest.yaml").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def guard_hooks(tmp_path_factory: pytest.TempPathFactory) -> dict[tuple[str, str], Hooks]:
    """The hooks file each ask-only guard's built package ships, with a reader of the package, per label key."""
    out = tmp_path_factory.mktemp("built")
    hooks = {}
    for pid in ASK_ONLY_GUARDS:
        tree = Path(ROWS[pid]["path"]).parent.as_posix()
        subprocess.run(
            [sys.executable, "-m", "chock", "plugin", "build", "--repo", str(ROOT), "--policies-dir", tree, "--format", "all",
             "--policy", pid, "--out-dir", str(out / pid)],
            check=True, capture_output=True, text=True,
        )  # fmt: skip
        for key, fmt in CLIENTS:
            rel = packaging.supports(bundle_build.CLIENTS[fmt].package_agent, packaging.HOOKS)
            package = out / pid / fmt / pid
            hooks[pid, key] = Hooks((package / rel).read_text(encoding="utf-8"), package_reader(package))
    return hooks


@pytest.mark.parametrize(("key", "fmt"), CLIENTS)
def test_a_label_asks_only_where_the_client_can_prompt(
    key: str, fmt: str, guard_hooks: dict[tuple[str, str], Hooks]
) -> None:
    """An ask-only guard is held to the events it is wired at; every other label to the client's pre-tool event."""
    agent = bundle_build.CLIENTS[fmt].agent
    honours = VENDOR_CONFIG[agent]["verdicts"]["gates"].get(vendors.pre_tool_event(agent), {}).get("honours_escalate")
    for pid, row in ROWS.items():
        if row["label"][key]["keyword"] == "ask":
            can = True in guard_can_ask(guard_hooks[pid, key], agent) if pid in ASK_ONLY_GUARDS else honours
            assert can, f"{pid} says it asks on {key}, which cannot prompt where it is wired"


def test_cursor_and_codex_refuse_what_claude_asks() -> None:
    for pid in ("protect-ci-workflows", "scan-suppression-markers", "scan-secrets-entropy"):
        label = ROWS[pid]["label"]
        assert label["claude-code"]["keyword"] == "ask"
        assert label["cursor"]["keyword"] == label["codex"]["keyword"] == "block"
        assert "asks" not in label["cursor"]["says"] + label["codex"]["says"]


@pytest.mark.parametrize(
    ("key", "basis"), [("claude-code", "(measured)"), ("devin", "(vendor docs only, not seen in a live run)")]
)
def test_a_fail_open_client_says_a_hook_error_lets_the_action_through_and_how_that_was_established(
    key: str, basis: str
) -> None:
    hooked = [r["label"][key]["says"] for r in ROWS.values() if r["label"][key]["keyword"] != "advise"]
    assert hooked
    assert all(says.endswith(f"If the hook errors, the action goes through {basis}") for says in hooked)
    assert all("If the hook errors" not in r["label"]["cursor"]["says"] for r in ROWS.values())


def test_a_blocking_units_ask_cases_are_refused_where_the_client_cannot_prompt() -> None:
    """Catalog review M1: guard-deletion asks on a removed check, and codex and devin cannot ask."""
    codex, devin = (ROWS["guard-deletion"]["label"][key]["says"] for key in ("codex", "devin"))
    assert codex.startswith("blocks") and "it refuses at the write" in codex and "cannot prompt" in codex
    assert devin.startswith("blocks") and "it shows nothing at turn end" in devin
    assert "it asks at the write" in ROWS["guard-deletion"]["label"]["claude-code"]["says"]
    assert (
        "it refuses, because this client cannot prompt before a shell command"
        in (ROWS["block-destructive-commands"]["label"]["codex"]["says"])
    )
    assert "Where its description says it asks" not in ROWS["java-security"]["label"]["codex"]["says"]


def test_every_row_carries_its_manifests_lifecycle_status() -> None:
    for pid, row in ROWS.items():
        assert row["status"] == _manifest(pid)["lifecycle"]["status"]
    assert ROWS["rtk-dangerous-actions-blocker"]["label"]["status"]["says"].startswith("deprecated")


def test_only_a_deprecated_policy_carries_a_status_badge() -> None:
    for pid, row in ROWS.items():
        badge = row["label"].get("status")
        assert (badge is not None) == (row["status"] == "deprecated"), pid
        assert badge is None or badge["keyword"] == "deprecated"
    assert status_label({"lifecycle": {"status": "draft"}}) is None
    assert status_label({"lifecycle": {"status": "production"}}) is None


def test_no_generated_reader_facing_file_says_draft() -> None:
    files = [ROOT / "README.md", ROOT / "llms.txt", *ROOT.glob("docs/*/README.md")]
    for policy_dir in policy_dirs():
        files += [policy_dir / "plugin.json", *policy_dir.glob("skills/*/SKILL.md")]
    said = [
        f.relative_to(ROOT).as_posix() for f in files if f.is_file() and DRAFT.search(f.read_text(encoding="utf-8"))
    ]
    said += [f"registry.yaml label of {pid}" for pid, row in ROWS.items() if DRAFT.search(json.dumps(row["label"]))]
    assert said == []


def test_a_policy_whose_enforcement_no_plugin_carries_is_text_only() -> None:
    text_only = {
        pid for pid, row in ROWS.items() if row["label"]["claude-code"]["says"].startswith("text only in a plugin")
    }
    declared = {
        d.name for d in policy_dirs() if classify(d, yaml.safe_load((d / "manifest.yaml").read_text()))[0] != NONE
    }
    assert text_only == {
        "protect-main-branch",
        "limit-diff-size",
        "block-commit-trailers",
        "firecrawl-fallback-only",
        "token-efficiency",
        "scan-secrets-prompt",
    }
    assert text_only <= declared
    for pid in text_only:
        assert all(v["keyword"] == "advise" for k, v in ROWS[pid]["label"].items() if k not in {"misses", "status"})


def test_dated_data_states_its_date_and_that_reinstalling_updates_it() -> None:
    for pid in ("compromised-package-ioc", "verify-mcp-allowlist"):
        data = ROWS[pid]["label"]["data"]
        assert data["as_of"] in data["says"]
        assert "Re-run the install to update it" in data["says"]
    assert sum("data" in r["label"] for r in ROWS.values()) == 2


def test_a_catalog_policy_cannot_take_the_user_prefix(monkeypatch, capsys) -> None:
    assert check_registry.reserved_ids(["my-policy", "mystery", "scan-secrets", "my-"]) == ["my-", "my-policy"]
    real = check_registry.entries_on_disk
    monkeypatch.setattr(check_registry, "entries_on_disk", lambda: {**real(), "my-extra": "base/my-extra"})
    assert check_registry.main() == 1
    assert "reserved for user policies: my-extra" in capsys.readouterr().out


def test_no_published_policy_uses_the_user_prefix() -> None:
    assert check_registry.reserved_ids(list(ROWS)) == []


@pytest.mark.parametrize("pid", ASK_ONLY_GUARDS)
def test_an_ask_only_guard_has_no_refusing_exit(pid: str) -> None:
    """The catalog may label a guard as asking only while nothing it ships or proves refuses."""
    impl = ROOT / ROWS[pid]["path"] / "implementations"
    source = "\n".join(p.read_text(encoding="utf-8") for p in impl.glob("*.py"))
    assert not re.search(r"\bBLOCK\b|return 1\b|exit\(1\)", source)
    suite = yaml.safe_load((ROOT / ROWS[pid]["path"] / "evals" / "suite.yaml").read_text(encoding="utf-8"))
    verdicts = {c["execute"]["expect"] for c in suite["suite"]["cases"] if c.get("execute")}
    assert verdicts == {"ask", "allow"}


#: CHOCK_CAN_ASK at the events the guard is wired at (chock a2dd3de, agentseam `verdicts.gates`).
WIRED_CAN_ASK = {
    "claude-code": {True},
    "cursor": {True},
    "codex": {False},
    "copilot": {True, False},
    "devin": {False},
}


@pytest.mark.parametrize("pid", ASK_ONLY_GUARDS)
@pytest.mark.parametrize(("key", "fmt"), CLIENTS)
def test_an_ask_only_guards_wired_events_are_what_the_engine_passes(
    pid: str, key: str, fmt: str, guard_hooks: dict[tuple[str, str], Hooks]
) -> None:
    assert guard_can_ask(guard_hooks[pid, key], bundle_build.CLIENTS[fmt].agent) == WIRED_CAN_ASK[key]


@pytest.mark.parametrize("pid", ASK_ONLY_GUARDS)
def test_an_ask_only_guard_asks_where_the_client_can_prompt_and_is_not_enforced_elsewhere(pid: str) -> None:
    label = ROWS[pid]["label"]
    assert label["claude-code"] == {"keyword": "ask", "says": GUARD_ASKS + fail_open_qualifier("claude_code")}
    assert label["cursor"] == {"keyword": "ask", "says": GUARD_ASKS}
    assert label["copilot"] == {
        "keyword": "ask",
        "says": GUARD_SPLIT["vscode_copilot"] + fail_open_qualifier("vscode_copilot"),
    }
    assert "Not enforced in Copilot CLI" in label["copilot"]["says"]
    for key in ("codex", "devin"):
        assert label[key] == {"keyword": "advise", "says": GUARD_NOT_ENFORCED}


def _hooks(event: str) -> Hooks:
    return Hooks(json.dumps({"hooks": {event: [{"hooks": [{"command": "x --guard g.py"}]}]}}))


def test_honest_guard_leaves_other_policies_and_grades_alone() -> None:
    hooks = _hooks("PreToolUse")
    assert honest_guard("block-secret-store-reads", bundle_grade.BLOCKS, "x", hooks, "claude_code") == (
        bundle_grade.BLOCKS,
        "x",
    )
    assert honest_guard(ASK_ONLY_GUARDS[0], bundle_grade.ADVISORY, "x", hooks, "claude_code") == (
        bundle_grade.ADVISORY,
        "x",
    )


def test_honest_guard_reads_the_wired_event_not_the_agents_pre_tool_event() -> None:
    pid = ASK_ONLY_GUARDS[0]
    assert vendors.pre_tool_event("cursor") == "preToolUse"
    assert honest_guard(pid, bundle_grade.BLOCKS, "x", _hooks("beforeShellExecution"), "cursor") == (
        bundle_grade.ASKS,
        GUARD_ASKS,
    )
    assert honest_guard(pid, bundle_grade.BLOCKS, "x", _hooks("preToolUse"), "cursor") == (
        bundle_grade.ADVISORY,
        GUARD_NOT_ENFORCED,
    )


def test_an_event_the_engine_does_not_list_is_not_enforced() -> None:
    assert guard_can_ask(_hooks("SomeFutureEvent"), "claude_code") == {False}
    assert honest_guard(ASK_ONLY_GUARDS[0], bundle_grade.BLOCKS, "x", _hooks("SomeFutureEvent"), "claude_code")[0] == (
        bundle_grade.ADVISORY
    )


def test_a_split_client_without_wording_stops_the_generator(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delitem(GUARD_SPLIT, "vscode_copilot")
    with pytest.raises(SystemExit, match="GUARD_SPLIT"):
        honest_guard(ASK_ONLY_GUARDS[0], bundle_grade.BLOCKS, "x", _hooks("PreToolUse"), "vscode_copilot")


#: A guard plus an asking gate wired at Claude Code's write and turn-end events.
GUARD_AND_GATE = Hooks(
    json.dumps(
        {
            "hooks": {
                e: [{"hooks": [{"command": "x --guard g.py"}, {"command": "x --gate"}]}] for e in ("PreToolUse", "Stop")
            }
        }
    )
)
ASKED = (
    bundle_grade.ASKS,
    "refuses a matched shell command before it runs. Asks on an agent's file writes. It warns at turn end",
)


def test_honest_asks_reads_the_engines_semicolon_wording() -> None:
    says = "refuses a matched shell command before it runs; asks on an agent's file writes and at turn end"
    assert honest_asks(bundle_grade.ASKS, says, GUARD_AND_GATE, "claude_code") == ASKED


def test_honest_asks_reads_the_engines_sentence_wording() -> None:
    says = "refuses a matched shell command before it runs. Asks on an agent's file writes and at turn end"
    assert honest_asks(bundle_grade.ASKS, says, GUARD_AND_GATE, "claude_code") == ASKED

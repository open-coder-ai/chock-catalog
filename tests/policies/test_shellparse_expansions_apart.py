"""Lines that hold something run apart from them, something unfinished, or a mark inside `${...}`."""

from __future__ import annotations

from types import ModuleType, SimpleNamespace

import pytest
from policies import guardkit, linearkit
from policies.linearkit import assert_linear

AGENT, CI, HOOKS, DESTRUCTIVE = (
    "protect-agent-config",
    "protect-ci-workflows",
    "block-no-verify",
    "block-destructive-commands",
)
MODULES: dict[str, ModuleType] = {policy: guardkit.load_guard(policy) for policy in (AGENT, CI, HOOKS, DESTRUCTIVE)}
NESTED = 'echo "$(a "$(b "$(c "$(d "$(e)")")")")"'
UNREAD = 'echo "$(echo ${x%(*})"'


@pytest.fixture
def workspace(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    for name in ("CHOCK_TOOL", "CHOCK_HOOK_CWD"):
        monkeypatch.delenv(name, raising=False)


def verdict(policy: str, raw: str, monkeypatch: pytest.MonkeyPatch) -> int:
    monkeypatch.setenv("CHOCK_RAW_COMMAND", raw)
    return MODULES[policy].run([])


@pytest.mark.usefixtures("workspace")
@pytest.mark.parametrize(
    ("policy", "raw"),
    [
        (AGENT, "cd .claude; trap 'cd /tmp' EXIT; rm settings.json"),
        (AGENT, "cd .claude; coproc cd /tmp; rm settings.json"),
        (CI, "cd .github/workflows; trap 'cd /tmp' EXIT; rm ci.yml"),
        (CI, "cd .github/workflows; coproc cd /tmp; rm ci.yml"),
        (CI, "pushd .github/workflows >/dev/null; trap 'popd >/dev/null' EXIT; rm ci.yml"),
        (CI, "trap 'rm .github/workflows/ci.yml' EXIT"),
        (CI, "coproc rm .github/workflows/ci.yml"),
        (HOOKS, "true; ls; export AI_AGENT= <<E"),
        (HOOKS, "echo chock_end_of_line; export AI_AGENT= <<E"),
        *((HOOKS, f'{prefix}; git commit -m "a; b" --no-verify') for prefix in (NESTED, UNREAD)),
        *((CI, f"{prefix}; rm \\\n.github/workflows/ci.yml") for prefix in (NESTED, UNREAD)),
        *((DESTRUCTIVE, f'{prefix}; git -C "a;b" reset --hard') for prefix in (NESTED, UNREAD)),
        (DESTRUCTIVE, 'echo "$(echo ${x#)}; rm -rf /)"'),
        (DESTRUCTIVE, 'echo "$(echo ${x#(}; rm -rf /)"'),
        (DESTRUCTIVE, 'x="$(time case $1 in a) rm -rf /;; esac)"'),
        (DESTRUCTIVE, 'x="$(! case $1 in a) rm -rf /;; esac)"'),
        (DESTRUCTIVE, 'echo "$(echo "$(echo "$(echo "$(echo "$(rm -rf /)")")")")"'),
    ],
)
def test_the_line_is_still_stopped(monkeypatch: pytest.MonkeyPatch, policy: str, raw: str) -> None:
    assert verdict(policy, raw, monkeypatch) in (1, 3)


@pytest.mark.usefixtures("workspace")
@pytest.mark.parametrize("prefix", [NESTED, UNREAD])
def test_a_message_after_an_unread_word_stays_a_message(monkeypatch: pytest.MonkeyPatch, prefix: str) -> None:
    raw = f'{prefix}; git commit -m "never git push --force, nor rm -rf /"'
    assert verdict(DESTRUCTIVE, raw, monkeypatch) == 0


@pytest.mark.usefixtures("workspace")
@pytest.mark.parametrize("end", ["E''", 'E""', "'E'", "\\E"])
def test_a_quoted_end_word_makes_the_body_text(monkeypatch: pytest.MonkeyPatch, end: str) -> None:
    assert verdict(AGENT, f"cat <<{end}\n$(rm -r .chock)\nE", monkeypatch) == 0


@pytest.mark.usefixtures("workspace")
@pytest.mark.parametrize(
    ("raw", "code"),
    [
        ("gh --help", 0),
        ("trap 'gh' EXIT", 0),
        ("trap 'gh' EXIT; gh issue close 5", 3),
        ("gh -R a/b; gh issue close 5", 3),
    ],
)
def test_a_bare_gh_is_no_fault(monkeypatch: pytest.MonkeyPatch, raw: str, code: int) -> None:
    monkeypatch.setenv("CHOCK_RAW_COMMAND", raw)
    assert guardkit.load_guard("block-unapproved-egress").run([]) == code


@pytest.mark.parametrize("tail", ["", "\ngit reset --hard"], ids=["alone", "then-command"])
def test_the_slowest_long_line_is_read_in_linear_time(monkeypatch: pytest.MonkeyPatch, tail: str) -> None:
    monkeypatch.setattr(linearkit, "SHORT", 5_000)
    monkeypatch.setattr(linearkit, "LONG", 20_000)
    sp = guardkit.load_shellparse("block-destructive-commands")
    assert_linear(SimpleNamespace(search=sp.commands), lambda size: '"$(' * (size // 3) + tail)


@pytest.mark.parametrize("policy", guardkit.policies_with_shellparse())
def test_an_apart_command_stays_on_the_line_too(policy: str) -> None:
    sp = guardkit.load_shellparse(policy)
    assert [c.name for c in sp.commands("coproc mark a")] == ["coproc", "mark"]
    assert [c.name for c in sp.commands("trap 'mark' EXIT")] == ["trap", "mark"]
    assert "mark" in [c.name for c in sp.commands('echo "$(' * 40 + "mark" + ')"' * 40)]
    many = " ".join([UNREAD] * 1500)
    assert "echo" in [c.name for c in sp.commands(many)]

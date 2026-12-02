"""tools/replay_scripts.py: a pack's commit-msg or pre-commit `hook.script`, replayed over history as the git hook runs it."""

from __future__ import annotations

import subprocess
from pathlib import Path

import measure_false_positives as mfp
import pytest
import replay_scripts as rs
from build_tools.selkit import git, write
from build_tools.test_measure_false_positives import GATE, commit, pack, row


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """Three commits: a clean a.txt, a BAD line added to it, then BAD in a .md."""
    git(tmp_path, "init", "-q", "-b", "main")
    pack(tmp_path, "demo", GATE)
    commit(tmp_path, "a.txt", "fine\n")
    commit(tmp_path, "a.txt", "fine\nBAD\n")
    commit(tmp_path, "notes.md", "BAD\n")
    return tmp_path


MSG_SCRIPT = (
    "import sys\n"
    "text = open(sys.argv[1], encoding='utf-8').read()\n"
    "if 'LEAK' in text:\n"
    "    print('message leaks', file=sys.stderr)\n"
    "    sys.exit(1)\n"
)
# Judges the index and HEAD as git shows them: what a pre-commit hook sees.
INDEX_SCRIPT = (
    "import subprocess, sys\n"
    "added = subprocess.run(['git', 'diff', '--cached', '-U0', '--', 'a.txt'], capture_output=True, text=True).stdout\n"
    "if any(line.startswith('+') and 'BAD' in line for line in added.splitlines()):\n"
    "    print('bad line staged', file=sys.stderr)\n"
    "    sys.exit(1)\n"
)


def event_pack(root: Path, pid: str, event: str, text: str, **over: str) -> None:
    """A pack with a `hook.script` on `on` (default `event`) and the script file `<pid>-<event>.py`."""
    on = over.get("on", event)
    write(root, f"base/{pid}/manifest.yaml", f'id: {pid}\nartifact: hook\nhook:\n  script:\n    "on": [{on}]\n')
    write(root, f"base/{pid}/implementations/{over.get('name', f'{pid}-{event}.py')}", text)


@pytest.fixture
def messages(tmp_path: Path) -> Path:
    """Three commits with messages: clean, one that names LEAK, clean."""
    git(tmp_path, "init", "-q", "-b", "main")
    for i, msg in enumerate(["first", "second LEAK here", "third"]):
        write(tmp_path, f"f{i}.txt", f"{i}\n")
        git(tmp_path, "add", ".")
        git(tmp_path, "-c", "user.email=t@chock.invalid", "-c", "user.name=t", "commit", "-qm", msg)
    return tmp_path


def test_a_commit_msg_script_refuses_one_message_and_allows_the_others(messages: Path) -> None:
    event_pack(messages, "msg", "commit-msg", MSG_SCRIPT)
    msg = row(mfp.measure(messages, ["msg"], 300), "msg")
    assert (msg["replay"], msg["judged"], msg["fires"], msg["errors"]) == ("commit-msg", 3, 1, 0)
    assert msg["details"][0]["subject"] == "second LEAK here"
    assert msg["details"][0]["verdict"] == "block"
    assert msg["details"][0]["items"][0]["message"] == "message leaks"


@pytest.mark.parametrize(
    ("code", "verdict", "errors"),
    [(0, None, 0), (4, "warn", 0), (3, "ask", 0), (1, "block", 0), (2, "block", 3), (7, "block", 3)],
)
def test_the_exit_code_is_read_as_the_installed_hook_shim_reads_it(
    messages: Path, code: int, verdict: str | None, errors: int
) -> None:
    event_pack(messages, "code", "commit-msg", f"import sys\nprint('words', file=sys.stderr)\nsys.exit({code})\n")
    got = row(mfp.measure(messages, ["code"], 300), "code")
    assert got["fires"] == (0 if verdict is None else 3)
    assert got["errors"] == errors
    assert {f["verdict"] for f in got["details"]} <= {verdict}


def test_a_commit_msg_script_gets_the_message_file_as_argv_one_and_cwd_the_corpus(messages: Path) -> None:
    text = "import os, sys\nok = sys.argv[1:] and os.path.isfile(sys.argv[1]) and os.path.isdir('.git')\nsys.exit(0 if ok else 2)\n"
    event_pack(messages, "argv", "commit-msg", text)
    assert row(mfp.measure(messages, ["argv"], 300), "argv")["fires"] == 0


def test_agent_markers_and_waivers_are_unset_in_the_script_environment(
    messages: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    names = ("CHOCK_AGENT_COMMIT", "CLAUDECODE", "AI_AGENT", "CHOCK_ALLOW", "CHOCK_ALLOW_ALL")
    for name in names:
        monkeypatch.setenv(name, "1")
    text = f"import os, sys\nsys.exit(1 if any(n in os.environ for n in {names!r}) else 0)\n"
    event_pack(messages, "env", "commit-msg", text)
    assert row(mfp.measure(messages, ["env"], 300), "env")["fires"] == 0


def test_a_pre_commit_script_judges_each_commit_against_its_parent(repo: Path) -> None:
    event_pack(repo, "idx", "pre-commit", INDEX_SCRIPT)
    idx = row(mfp.measure(repo, ["idx"], 300), "idx")
    assert (idx["replay"], idx["judged"], idx["fires"], idx["errors"]) == ("pre-commit", 3, 1, 0)
    assert idx["details"][0]["subject"] == "add a.txt"
    assert idx["details"][0]["items"][0]["message"] == "bad line staged"


def test_the_manifest_name_commit_is_the_pre_commit_script(repo: Path) -> None:
    event_pack(repo, "named", "pre-commit", INDEX_SCRIPT, on="commit")
    assert row(mfp.measure(repo, ["named"], 300), "named")["replay"] == "pre-commit"


def test_the_corpus_is_untouched_by_either_replay(repo: Path) -> None:
    event_pack(repo, "idx", "pre-commit", INDEX_SCRIPT)
    event_pack(repo, "msg", "commit-msg", MSG_SCRIPT)
    git(repo, "add", ".")
    git(repo, "-c", "user.email=t@chock.invalid", "-c", "user.name=t", "commit", "-qm", "packs")

    def state() -> tuple[str, bytes, str, str]:
        return (
            mfp.git(repo, "for-each-ref"),
            (repo / ".git" / "index").read_bytes(),
            mfp.git(repo, "status", "--porcelain") + mfp.git(repo, "worktree", "list"),
            mfp.git(repo, "rev-parse", "HEAD"),
        )

    before = state()
    mfp.measure(repo, ["idx", "msg"], 300)
    assert state() == before


def test_a_script_at_pre_push_is_not_replayed(repo: Path) -> None:
    event_pack(repo, "push", "pre-push", "import sys\nsys.exit(1)\n", on="push")
    got = row(mfp.measure(repo, ["push"], 300), "push")
    assert (got["status"], got["reason"]) == ("unmeasurable", "pre-push scripts are not replayed")


def test_a_script_pack_with_no_script_file_or_two_events_is_unmeasurable(repo: Path) -> None:
    event_pack(repo, "ghost", "commit-msg", "", name="other.py")
    write(repo, "base/two/manifest.yaml", 'id: two\nhook:\n  script:\n    "on": [commit-msg, pre-commit]\n')
    got = mfp.measure(repo, ["ghost", "two"], 300)
    assert "no implementations/ghost-commit-msg" in row(got, "ghost")["reason"]
    assert "one replay per record" in row(got, "two")["reason"]


def test_a_script_that_imports_the_network_is_unmeasurable(messages: Path) -> None:
    event_pack(messages, "net", "commit-msg", "import urllib.request\n")
    assert "imports urllib.request" in row(mfp.measure(messages, ["net"], 300), "net")["reason"]


def test_a_shell_script_is_run_by_bash(messages: Path) -> None:
    text = 'grep -q LEAK "$1" && { echo leak >&2; exit 1; }\nexit 0\n'
    event_pack(messages, "sh", "commit-msg", text, name="sh-commit-msg.sh")
    sh = row(mfp.measure(messages, ["sh"], 300), "sh")
    assert (sh["replay"], sh["fires"]) == ("commit-msg", 1)


def test_the_report_names_what_was_replayed(messages: Path, repo: Path) -> None:
    event_pack(messages, "msg", "commit-msg", MSG_SCRIPT)
    text = mfp.render(mfp.measure(messages, ["msg"], 300))
    assert "replay" in text.splitlines()[2]
    assert "commit-msg" in text.splitlines()[3]
    assert "gate" in mfp.render(mfp.measure(repo, ["demo"], 300)).splitlines()[3]


def test_a_script_that_outlives_the_timeout_is_an_error(messages: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rs, "SCRIPT_TIMEOUT", 0.2)
    event_pack(messages, "slow", "commit-msg", "import time\ntime.sleep(5)\n")
    slow = row(mfp.measure(messages, ["slow"], 1), "slow")
    assert (slow["fires"], slow["errors"]) == (1, 1)
    assert "timed out" in slow["details"][0]["items"][0]["message"]


def test_a_corpus_that_cannot_be_cloned_is_reported_as_not_replayable(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = subprocess.run

    def refuse_clone(cmd: list[str], *args: object, **kw: object) -> subprocess.CompletedProcess[str]:
        if cmd[1] == "clone":
            raise subprocess.CalledProcessError(128, cmd, stderr="no clone for you\n")
        return real(cmd, *args, **kw)

    event_pack(repo, "idx", "pre-commit", INDEX_SCRIPT)
    monkeypatch.setattr(rs.subprocess, "run", refuse_clone)
    idx = row(mfp.measure(repo, ["idx"], 300), "idx")
    assert idx["status"] == "unmeasurable"
    assert idx["reason"] == "pre-commit not replayable: cannot clone the corpus (no clone for you)"

"""tools/measure_false_positives.py: replay a pack's gate over history, count the commits it fires on."""

from __future__ import annotations

import json
import runpy
import subprocess
import sys
from pathlib import Path

import measure_false_positives as mfp
import pytest
from build_tools.selkit import GIT, git, write

GATE = """kind: content_regex
"on": [commit]
action: warn
params: {content_pattern: BAD, scan: added_lines}
"""

SCRIPT_GATE = 'kind: script\n"on": [commit]\naction: warn\nparams: {script: gate.py}\n'

FINDING = '{"findings": [{"key": "k", "path": "a.txt", "line": 2, "rule": "r1", "message": "bad line"}]}'
FIND_SCRIPT = f"import json, sys\nw = json.load(sys.stdin)['writes']\nif any('BAD' in t for t in w.values()):\n    print('{FINDING}')\n    sys.exit(4)\n"
REFUSE_SCRIPT = "import sys\nprint('not allowed here', file=sys.stderr)\nsys.exit(1)\n"
CRASH_SCRIPT = "import sys\nprint('Traceback (most recent call last)', file=sys.stderr)\nsys.exit(1)\n"


def pack(root: Path, pid: str, gate: str | None, scope: str = '["*.txt"]', folder: str = "base") -> None:
    """A pack with a `hook.gate` made of the given indented YAML, bounded to `scope`."""
    body = f"id: {pid}\nartifact: hook\napplies_to:\n  paths: {scope}\n"
    if gate is not None:
        body += "hook:\n  gate:\n" + "".join(f"    {line}\n" for line in gate.splitlines())
    write(root, f"{folder}/{pid}/manifest.yaml", body)


def script(root: Path, pid: str, text: str, gate: str = SCRIPT_GATE) -> None:
    pack(root, pid, gate)
    write(root, f"base/{pid}/implementations/gate.py", text)


def commit(root: Path, rel: str, text: str) -> None:
    write(root, rel, text)
    git(root, "add", ".")
    git(root, "-c", "user.email=t@chock.invalid", "-c", "user.name=t", "commit", "-qm", f"add {rel}")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """Three commits: ok.txt is clean, then a BAD line in a .txt (the gate's scope), then BAD in a .md (out of it)."""
    git(tmp_path, "init", "-q", "-b", "main")
    pack(tmp_path, "demo", GATE)
    commit(tmp_path, "a.txt", "fine\n")
    commit(tmp_path, "a.txt", "fine\nBAD\n")
    commit(tmp_path, "notes.md", "BAD\n")
    return tmp_path


def row(report: dict, pid: str) -> dict:
    return next(r for r in report["packs"] if r["pack"] == pid)


def test_a_gate_firing_on_one_of_two_judged_commits_is_fifty_percent(repo: Path) -> None:
    report = mfp.measure(repo, ["demo"], 300)
    demo = row(report, "demo")
    assert (demo["replayed"], demo["judged"], demo["fires"], demo["rate"]) == (3, 2, 1, 50.0)
    assert demo["details"][0]["subject"] == "add a.txt"
    assert demo["details"][0]["items"] == [{"path": "a.txt", "line": 0, "rule": "", "message": "content pattern"}]


def test_a_commit_outside_the_gates_scope_is_not_judged(repo: Path) -> None:
    pack(repo, "md-only", GATE, scope='["*.md"]')
    git(repo, "add", ".")
    git(repo, "-c", "user.email=t@chock.invalid", "-c", "user.name=t", "commit", "-qm", "pack")
    assert row(mfp.measure(repo, ["md-only"], 300), "md-only")["judged"] == 1


def test_a_pack_nothing_in_history_touches_has_no_rate(repo: Path) -> None:
    pack(repo, "never", GATE, scope='["*.nothing"]')
    demo = row(mfp.measure(repo, ["never"], 300), "never")
    assert (demo["judged"], demo["rate"]) == (0, None)
    assert "n/a" in mfp.render(mfp.measure(repo, ["never"], 300))


def test_limit_bounds_the_replay_and_the_root_commit_is_judged(repo: Path) -> None:
    assert row(mfp.measure(repo, ["demo"], 1), "demo")["replayed"] == 1
    root = row(mfp.measure(repo, ["demo"], 300), "demo")
    assert root["replayed"] == 3


def test_the_tool_writes_nothing_to_the_repo(repo: Path) -> None:
    before = {p: p.read_bytes() for p in repo.rglob("*") if p.is_file() and ".git" not in p.parts}
    mfp.measure(repo, ["demo"], 300)
    after = {p: p.read_bytes() for p in repo.rglob("*") if p.is_file() and ".git" not in p.parts}
    assert before == after
    status = subprocess.run([GIT, "status", "--porcelain"], cwd=repo, capture_output=True, text=True, check=True)
    assert status.stdout == ""


@pytest.mark.parametrize(
    ("gate", "reason"),
    [
        (None, "declares no hook gate"),
        ('kind: content_regex\n"on": [push]\naction: warn\n', "not judged at commit"),
        ('kind: session_state\n"on": [commit]\naction: warn\n', "cannot be replayed"),
    ],
)
def test_a_pack_that_cannot_be_replayed_is_unmeasurable(repo: Path, gate: str | None, reason: str) -> None:
    pack(repo, "odd", gate)
    odd = row(mfp.measure(repo, ["odd"], 300), "odd")
    assert odd["status"] == "unmeasurable"
    assert reason in odd["reason"]
    assert "unmeasurable" in mfp.render(mfp.measure(repo, ["odd"], 300))


def test_a_pack_that_imports_the_network_is_unmeasurable(repo: Path) -> None:
    script(repo, "net", "import socket\n")
    assert "imports socket" in row(mfp.measure(repo, ["net"], 300), "net")["reason"]


def test_an_unknown_pack_is_unmeasurable(repo: Path) -> None:
    assert row(mfp.measure(repo, ["ghost"], 300), "ghost")["reason"] == "no such pack"


def test_a_script_gate_reports_its_findings_with_rule_and_line(repo: Path) -> None:
    script(repo, "scr", FIND_SCRIPT)
    scr = row(mfp.measure(repo, ["scr"], 300), "scr")
    assert (scr["judged"], scr["fires"], scr["errors"]) == (2, 1, 0)
    assert scr["details"][0]["items"] == [{"path": "a.txt", "line": 2, "rule": "r1", "message": "bad line"}]
    assert "a.txt:2 [r1] bad line" in mfp.render(mfp.measure(repo, ["scr"], 300))


def test_a_script_that_refuses_in_words_is_a_fire_and_a_crash_is_an_error(repo: Path) -> None:
    script(repo, "words", REFUSE_SCRIPT)
    script(repo, "boom", CRASH_SCRIPT)
    report = mfp.measure(repo, ["words", "boom"], 300)
    words, boom = row(report, "words"), row(report, "boom")
    assert (words["fires"], words["errors"]) == (2, 0)
    assert words["details"][0]["items"] == [{"path": "", "line": 0, "rule": "", "message": "not allowed here"}]
    assert (boom["fires"], boom["errors"]) == (2, 2)


def test_observe_packs_are_the_ones_whose_gate_warns(repo: Path) -> None:
    pack(repo, "strict", GATE.replace("warn", "block"))
    pack(repo, "plain", None)
    write(repo, "base/empty/manifest.yaml", "")
    assert mfp.observe_packs(repo) == ["demo"]


def test_a_pack_found_under_any_top_level_folder_is_measured(repo: Path) -> None:
    pack(repo, "elsewhere", GATE, folder="agentic-security")
    assert mfp.pack_dir(repo, "elsewhere") == repo / "agentic-security" / "elsewhere"


def test_two_runs_over_the_same_range_print_the_same_json(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    runs = []
    for _ in range(2):
        assert mfp.main(["demo", "--json", "--root", str(repo)]) == 0
        runs.append(capsys.readouterr().out)
    assert runs[0] == runs[1]
    assert json.loads(runs[0])["packs"][0]["fires"] == 1


def test_the_text_report_lists_each_fire_and_the_wall_time_goes_to_stderr(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert mfp.main(["--root", str(repo)]) == 0
    seen = capsys.readouterr()
    assert "demo" in seen.out
    assert "50.0%" in seen.out
    assert "demo warn at" in seen.out
    assert seen.err.startswith("wall time ")


def test_running_the_file_as_a_script_exits_zero(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["measure_false_positives.py", "demo", "--root", str(repo)])
    with pytest.raises(SystemExit) as stop:
        runpy.run_path(mfp.__file__, run_name="__main__")
    assert stop.value.code == 0


@pytest.fixture
def shallow(repo: Path, tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A depth-2 clone of the fixture: two commits, the older one cut off from its parent."""
    dest = tmp_path_factory.mktemp("shallow") / "clone"
    subprocess.run([GIT, "clone", "-q", "--depth", "2", f"file://{repo}", str(dest)], check=True, capture_output=True)
    return dest


def test_a_shallow_boundary_commit_is_skipped_but_a_true_root_is_kept(repo: Path, shallow: Path) -> None:
    assert [subject for _, _, subject in mfp.commits(shallow, 300)] == ["add notes.md"]
    assert mfp.commits(shallow, 300)[0][1] != mfp.EMPTY_TREE
    assert mfp.commits(repo, 300)[-1][1] == mfp.EMPTY_TREE


def test_a_shallow_clone_is_refused_unless_allowed(shallow: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert mfp.main(["demo", "--root", str(shallow)]) == 2
    seen = capsys.readouterr()
    assert "shallow" in seen.err
    assert seen.out == ""
    assert mfp.main(["demo", "--allow-shallow", "--root", str(shallow)]) == 0
    assert "1 first-parent commits replayed" in capsys.readouterr().out


def test_the_replay_context_asks_git_once_per_distinct_arguments(repo: Path) -> None:
    cache: dict = {("rev-parse", "HEAD"): "seeded"}
    ctx = mfp.replay_context(mfp.load_engine(), repo, {"paths": ("*.txt",)}, ("sha", "parent"), cache)
    assert ctx._git("rev-parse", "HEAD") == "seeded"
    assert ctx._git("rev-parse", "--is-inside-work-tree").strip() == "true"
    assert cache[("rev-parse", "--is-inside-work-tree")].strip() == "true"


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
    monkeypatch.setattr(mfp, "SCRIPT_TIMEOUT", 0.2)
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
    monkeypatch.setattr(mfp.subprocess, "run", refuse_clone)
    idx = row(mfp.measure(repo, ["idx"], 300), "idx")
    assert idx["status"] == "unmeasurable"
    assert idx["reason"] == "pre-commit not replayable: cannot clone the corpus (no clone for you)"

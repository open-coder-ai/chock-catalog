"""ask-uncommitted-deletes: the guard asks before a command destroys a file git cannot give back, and only then.

Every case runs against a real repository built in tmp_path: untracked, modified, staged, ignored and clean files.
The eval suite replays in an empty repository, so the ask verdicts are proven here.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from policies import guardkit
from policies.scriptkit import git, init_repo, write

POLICY = "ask-uncommitted-deletes"
GUARD = guardkit.load_guard(POLICY)
ASK, OK = 3, 0
COMMITTED = {
    ".gitignore": "dist/\nnode_modules/\n*.log\n__pycache__/\n",
    "keep/a.txt": "a\n",
    "docs/guide.md": "g\n",
    "src/app.py": "app\n",
    "src/util.py": "util\n",
    "pkg/mod.py": "m\n",
    "other/app.py": "o\n",
}


def build(tmp_path: Path) -> Path:
    """A repository holding every state a file can be in."""
    repo = init_repo(tmp_path / "repo", COMMITTED)
    write(repo, {"src/app.py": "app changed\n", "src/util.py": "util staged\n"})
    git(repo, "add", "src/util.py")
    write(repo, {"added.py": "new\n"})
    git(repo, "add", "added.py")
    write(
        repo,
        {
            "notes.txt": "n\n",
            "scratch/tmp1.txt": "1\n",
            "scratch/tmp2.txt": "2\n",
            "build/out.o": "o\n",
            "dist/bundle.js": "b\n",
            "node_modules/x/index.js": "x\n",
            "build.log": "l\n",
            "pkg/__pycache__/m.pyc": "c\n",
        },
    )
    return repo


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    return build(tmp_path)


@pytest.fixture
def clean(tmp_path: Path) -> Path:
    return init_repo(tmp_path / "clean", COMMITTED)


ASKS = [
    ("rm notes.txt", "notes.txt (untracked)"),
    ("rm -f notes.txt", "notes.txt (untracked)"),
    ("rm -v notes.txt", "notes.txt (untracked)"),
    ("rm -- notes.txt", "notes.txt (untracked)"),
    ("rm ./notes.txt", "notes.txt (untracked)"),
    ("rm src/../notes.txt", "notes.txt (untracked)"),
    ("rm notes.*", "notes.txt (untracked)"),
    ("rm {notes.txt,keep/a.txt}", "notes.txt (untracked)"),
    ("rm -r scratch", "scratch/tmp1.txt (untracked)"),
    ("rm scratch/*", "scratch/tmp2.txt (untracked)"),
    ("rm -rf build", "build/out.o (untracked)"),
    ("rm src/app.py", "src/app.py (uncommitted changes)"),
    ("rm src/util.py", "src/util.py (uncommitted changes)"),
    ("rm added.py", "added.py (uncommitted changes)"),
    ("rm -r src", "src/app.py (uncommitted changes)"),
    ("rm src/*.py", "src/util.py (uncommitted changes)"),
    ("cd scratch && rm tmp1.txt", "scratch/tmp1.txt (untracked)"),
    ("git -C scratch status && rm notes.txt", "notes.txt (untracked)"),
    ("rm notes.txt && echo done", "notes.txt (untracked)"),
    ("echo hi; rm notes.txt", "notes.txt (untracked)"),
    ("sudo rm notes.txt", "notes.txt (untracked)"),
    ("bash -c 'rm notes.txt'", "notes.txt (untracked)"),
    ("git checkout -- src/app.py", "src/app.py (uncommitted changes)"),
    ("git checkout src/app.py", "src/app.py (uncommitted changes)"),
    ("git checkout HEAD -- src/app.py", "src/app.py (uncommitted changes)"),
    ("git checkout HEAD -- src/util.py", "src/util.py (uncommitted changes)"),
    ("git checkout HEAD src/util.py", "src/util.py (uncommitted changes)"),
    ("git -C . checkout -- src", "src/app.py (uncommitted changes)"),
    ("git restore src/app.py", "src/app.py (uncommitted changes)"),
    ("git restore --worktree src/app.py", "src/app.py (uncommitted changes)"),
    ("git restore --source=HEAD src/app.py", "src/app.py (uncommitted changes)"),
    ("git restore -s HEAD src/app.py", "src/app.py (uncommitted changes)"),
    ("git restore --staged --worktree src/util.py", "src/util.py (uncommitted changes)"),
    ("git rm -f src/app.py", "src/app.py (uncommitted changes)"),
    ("git rm -rf src", "src/util.py (uncommitted changes)"),
    ("mv keep/a.txt notes.txt", "notes.txt (untracked)"),
    ("cp keep/a.txt notes.txt", "notes.txt (untracked)"),
    ("cp scratch/tmp1.txt scratch/tmp2.txt", "scratch/tmp2.txt (untracked)"),
    ("cp keep/a.txt src/app.py", "src/app.py (uncommitted changes)"),
    ("mv other/app.py src", "src/app.py (uncommitted changes)"),
    ("cp -t src other/app.py", "src/app.py (uncommitted changes)"),
    ("mv --target-directory=src other/app.py", "src/app.py (uncommitted changes)"),
]


@pytest.mark.parametrize(("command", "named"), ASKS)
def test_a_command_that_destroys_a_file_git_cannot_return_asks_naming_it(command: str, named: str, repo: Path) -> None:
    prompt = GUARD.check(command, repo)
    assert prompt
    assert named in prompt
    assert "ask the person" in prompt.lower()
    assert "commit or stash" in prompt
    assert "their own shell" in prompt


def test_the_message_names_at_most_five_files_and_counts_the_rest(repo: Path) -> None:
    prompt = GUARD.check("rm -r src scratch build notes.txt added.py", repo)
    assert "and 2 more" in prompt


@pytest.mark.parametrize(
    "command",
    [
        'rm "$F"',
        "rm $(ls scratch)",
        "rm `ls scratch`",
        "git ls-files -o --exclude-standard | xargs rm",
        "xargs git rm -f < list.txt",
        "git ls-files -m | xargs git restore",
        "git ls-files -m | xargs git checkout --",
        "ls | xargs -I{} mv {} backup",
        "cp $SRC keep/b.txt",
        "cd $DIR && rm file.txt",
        "git checkout -- $F",
    ],
)
def test_a_target_the_guard_cannot_resolve_asks_when_the_repository_holds_changes(command: str, repo: Path) -> None:
    prompt = GUARD.check(command, repo)
    assert prompt
    assert "cannot be read" in prompt
    assert "untracked or modified" in prompt


@pytest.mark.parametrize(
    "command",
    [
        'rm "$F"',
        "git ls-files -o --exclude-standard | xargs rm",
        "cd $DIR && rm file.txt",
        "cp $SRC keep/b.txt",
    ],
)
def test_a_target_the_guard_cannot_resolve_passes_in_a_clean_repository(command: str, clean: Path) -> None:
    assert GUARD.check(command, clean) is None


ALLOWS = [
    "rm dist/bundle.js",
    "rm -rf dist",
    "rm -rf node_modules",
    "rm build.log",
    "rm -rf pkg/__pycache__",
    "rm keep/a.txt",
    "rm -rf docs",
    "rm nonexistent.txt",
    "rm scratch/nothing-*.txt",
    "rm -rf scratch2",
    "git restore --staged src/util.py",
    "git restore --staged added.py",
    "git restore --staged --source=HEAD src/util.py",
    "git restore keep/a.txt",
    "git restore src/util.py",
    "git checkout -- src/util.py",
    "git restore docs",
    "git restore notes.txt",
    "git checkout -- keep/a.txt",
    "git checkout main",
    "git checkout -b feature",
    "git checkout HEAD -- keep/a.txt",
    "git checkout",
    "git clean -n",
    "git clean -nd",
    "git clean -Xn",
    "git clean -X",
    "git rm --cached src/app.py",
    "git rm keep/a.txt",
    "git rm -f keep/a.txt",
    "git rm -f notes.txt",
    "mv keep/a.txt keep/b.txt",
    "cp keep/a.txt copy.txt",
    "cp keep/a.txt dist",
    "cp -n keep/a.txt notes.txt",
    "mv --no-clobber keep/a.txt notes.txt",
    "mv notes.txt scratch2",
    "cp keep/a.txt",
    "cp keep/a.txt scratch/",
    "git status",
    "git stash",
    "ls src",
    "echo rm notes.txt",
    "cat notes.txt",
    "cd keep && rm a.txt",
]


@pytest.mark.parametrize("command", ALLOWS)
def test_correct_work_passes(command: str, repo: Path) -> None:
    assert GUARD.check(command, repo) is None


def test_a_path_outside_the_repository_is_not_this_policys(repo: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("x\n")
    assert GUARD.check(f"rm {outside}", repo) is None
    assert GUARD.check("rm ../outside.txt", repo) is None
    assert GUARD.check(f"cp keep/a.txt {outside}", repo) is None


def test_a_command_outside_any_repository_passes(tmp_path: Path) -> None:
    (tmp_path / "loose.txt").write_text("x\n")
    assert GUARD.check("rm loose.txt", tmp_path) is None
    assert GUARD.check('rm "$F"', tmp_path) is None


def test_a_symlink_is_judged_as_the_link_not_its_target(repo: Path) -> None:
    (repo / "link.txt").symlink_to("keep/a.txt")
    assert "link.txt (untracked)" in GUARD.check("rm link.txt", repo)
    (repo / "keep" / "b.txt").symlink_to("../notes.txt")
    git(repo, "add", "keep/b.txt")
    git(repo, "commit", "-qm", "link")
    assert GUARD.check("rm keep/b.txt", repo) is None


def test_the_repository_state_is_read_at_the_guard_not_remembered(repo: Path) -> None:
    assert GUARD.check("rm src/app.py", repo)
    git(repo, "checkout", "--", "src/app.py")
    assert GUARD.check("rm src/app.py", repo) is None


def test_a_commit_makes_a_file_safe_to_remove(repo: Path) -> None:
    assert GUARD.check("rm notes.txt", repo)
    git(repo, "add", "notes.txt")
    git(repo, "commit", "-qm", "notes")
    assert GUARD.check("rm notes.txt", repo) is None


def test_a_file_name_with_spaces_and_a_dash_is_read_whole(repo: Path) -> None:
    write(repo, {"my notes.txt": "n\n", "-odd.txt": "o\n"})
    assert "my notes.txt (untracked)" in GUARD.check("rm 'my notes.txt'", repo)
    assert "-odd.txt (untracked)" in GUARD.check("rm -- -odd.txt", repo)


def test_a_shell_that_started_in_a_subfolder_resolves_from_there(repo: Path) -> None:
    assert "scratch/tmp1.txt (untracked)" in GUARD.check("rm tmp1.txt", repo / "scratch")
    assert GUARD.check("rm ../notes.txt", repo / "scratch")
    assert GUARD.check("rm -rf .", repo / "scratch") is None


def test_a_glob_that_matches_nothing_is_the_literal_word(repo: Path) -> None:
    assert GUARD.check("rm no-such-*.txt", repo) is None


def test_git_missing_is_a_fault_the_caller_reports(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", str(repo / "src"))
    with pytest.raises(OSError):
        GUARD.check("rm notes.txt", repo)

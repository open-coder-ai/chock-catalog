"""protect-agent-config: what a ref, a patch, a names file or an archive would write is read before the command is judged."""

from __future__ import annotations

import io
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest
from policies import guardkit

guard = guardkit.load_guard("protect-agent-config")

_GUARDED = "AGENTS.md"


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)  # noqa: S607


def _patch(name: str) -> str:
    return f"diff --git a/{name} b/{name}\n--- a/{name}\n+++ b/{name}\n@@ -1 +1 @@\n-a\n+b\n"


def _tar(path: Path, name: str) -> None:
    with tarfile.open(path, "w:gz") as out:
        info = tarfile.TarInfo(name)
        info.size = 1
        out.addfile(info, io.BytesIO(b"x"))


def _zip(path: Path, name: str) -> None:
    with zipfile.ZipFile(path, "w") as out:
        out.writestr(name, "x")


@pytest.fixture(params=["", "Sub"], ids=["root", "subfolder"])
def repo(request: pytest.FixtureRequest, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A repository whose `other` branch changes a guarded file and whose `plain` branch does not; the folder is the guard's."""
    top = tmp_path / "Repo"
    top.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main", str(top)], check=True, capture_output=True)  # noqa: S607
    _git(top, "config", "user.name", "t")
    _git(top, "config", "user.email", "t@example.invalid")
    for folder in ("", "Sub"):
        (top / folder).mkdir(exist_ok=True)
        (top / folder / _GUARDED).write_text("main\n")
        (top / folder / "app.py").write_text("main\n")
    _git(top, "add", "-A")
    _git(top, "commit", "-qm", "one")
    for branch, name in (("other", _GUARDED), ("plain", "app.py")):
        _git(top, "switch", "-qc", branch, "main")
        for folder in ("", "Sub"):
            (top / folder / name).write_text(f"{branch}\n")
        _git(top, "commit", "-qam", branch)
    _git(top, "switch", "-q", "main")
    here = top / request.param
    for stem, name in (("bad", _GUARDED), ("good", "app.py")):
        (here / f"{stem}.patch").write_text(_patch(name))
        (here / f"{stem}.list").write_text(f"{name}\n")
        _tar(here / f"{stem}.tgz", f"pkg/{name}")
        _zip(here / f"{stem}.zip", name)
    monkeypatch.chdir(here)
    monkeypatch.delenv("CHOCK_HOOK_CWD", raising=False)
    return here


@pytest.mark.parametrize(
    "raw",
    [
        "git checkout other -- .",
        "git checkout other .",
        "git restore --source=other .",
        "git restore -s other -- .",
        "git restore --source other --staged --worktree .",
        "git read-tree -u --reset other",
        "git read-tree -m -u main other",
        "git apply bad.patch",
        "git apply -3 bad.patch",
        "git apply < bad.patch",
        "git apply bad*.patch",
        "cat bad.patch | git apply",
        "git am bad.patch",
        "git am -3 < bad.patch",
        "patch -p1 < bad.patch",
        "patch -p1 -i bad.patch",
        "patch --input=bad.patch",
        "patch AGENTS.md good.patch",
        "xargs -a bad.list rm",
        "xargs --arg-file=bad.list rm",
        "xargs -abad.list rm -f",
        "parallel rm ::: AGENTS.md",
        "parallel 'rm -f {}' ::: app.py AGENTS.md",
        "parallel -j 4 rm :::: bad.list",
        "parallel -a bad.list rm",
        "echo AGENTS.md | parallel rm",
        "parallel ::: 'rm AGENTS.md'",
        "parallel 'echo x > {}' ::: AGENTS.md",
        "tar -xzf bad.tgz",
        "tar xzf bad.tgz",
        "bsdtar -xf bad.tgz",
        "bsdtar -xf x.tar -C .claude",
        "unzip bad.zip",
        "unzip -o bad.zip -d .",
        "unzip bad",
        "python3 -m zipfile -e bad.zip .",
        "python -m tarfile -e bad.tgz",
    ],
)
@pytest.mark.usefixtures("repo")
def test_what_the_source_writes_is_refused(raw: str) -> None:
    assert guard.check(raw) == guard.REASON


@pytest.mark.parametrize("raw", ["git stash -u", "git stash push --include-untracked", "git stash -a"])
def test_a_stash_that_takes_an_untracked_guarded_file_is_refused(repo: Path, raw: str) -> None:
    (repo / "new").mkdir()
    (repo / "new" / _GUARDED).write_text("x\n")
    assert guard.check(raw) == guard.REASON


def test_a_stash_all_takes_an_ignored_guarded_file_and_a_stash_u_does_not(repo: Path) -> None:
    top = repo if (repo / ".git").exists() else repo.parent
    (top / ".git" / "info" / "exclude").write_text("*.local.md\n*.patch\n*.list\n*.tgz\n*.zip\n")
    (repo / "CLAUDE.local.md").write_text("x\n")
    assert guard.check("git stash -u") is None
    assert guard.check("git stash --all") == guard.REASON


@pytest.mark.parametrize(
    "raw",
    [
        "git stash",
        "git stash -u",
        "git stash pop",
        "git pull",
        "git merge other",
        "git checkout other",
        "git checkout -b topic other",
        "git checkout .",
        "git checkout -- .",
        "git checkout plain -- .",
        "git restore .",
        "git restore --source=plain .",
        "git restore --source=other app.py",
        "git restore --source=other --staged .",
        "git restore --source=other -S .",
        "tar -xOf bad.tgz",
        "tar xOf bad.tgz",
        "tar -xzf bad.tgz --to-stdout",
        "git restore --source=nosuchref .",
        "git read-tree -u --reset plain",
        "git read-tree other",
        "git apply good.patch",
        "git apply --check bad.patch",
        "git apply --stat bad.patch",
        "git apply --cached bad.patch",
        "git apply missing.patch",
        "git am good.patch",
        "git am --continue",
        "patch -p1 < good.patch",
        "patch --dry-run -p1 < bad.patch",
        "xargs -a good.list rm",
        "xargs -a bad.list cat",
        "xargs -a missing.list rm",
        "parallel gzip ::: app.py",
        "parallel cat ::: AGENTS.md",
        "ls | parallel echo",
        "tar -xzf good.tgz",
        "tar -tzf bad.tgz",
        "tar -xzf bad.tgz -C /srv/unpack",
        "tar -xzf missing.tgz",
        "unzip good.zip",
        "unzip -l bad.zip",
        "unzip bad.zip -d /srv/unpack",
        "unzip bad.zip app.py",
        "python3 -m zipfile -l bad.zip",
        "python3 -m zipfile -e good.zip .",
        "cd /srv && tar -xzf bad.tgz",
    ],
)
@pytest.mark.usefixtures("repo")
def test_everyday_work_stays_silent(raw: str) -> None:
    assert guard.check(raw) is None


def test_a_patch_of_an_instruction_file_below_docs_asks(repo: Path) -> None:
    (repo / "doc.patch").write_text(_patch("docs/AGENTS.md"))
    assert guard.check("git apply doc.patch") == guard.ASK


def test_an_archive_too_long_to_list_is_refused(repo: Path) -> None:
    pathfile = guardkit.load_guard("protect-agent-config", "pathfile")
    with zipfile.ZipFile(repo / "many.zip", "w") as out:
        for n in range(pathfile.MEMBERS + 1):
            out.writestr(f"a/{n}", "")
    assert guard.check("unzip many.zip") == guard.REASON


@pytest.mark.parametrize(
    "raw",
    [
        "patch -o AGENTS.md app.py good.patch",
        "patch -d .claude -p1 < good.patch",
        "git read-tree -u --prefix=.claude/ plain",
    ],
)
@pytest.mark.usefixtures("repo")
def test_where_the_command_says_it_writes_is_refused(raw: str) -> None:
    assert guard.check(raw) == guard.REASON


@pytest.mark.parametrize(
    "raw",
    [
        "patch app.py < bad.patch",
        'git apply "$PATCH"',
        'cd "$D" && git checkout other -- .',
        "git read-tree -u --prefix=vendor/ other",
        "python3 -m zipfile -e bad.zip /srv/unpack",
    ],
)
@pytest.mark.usefixtures("repo")
def test_what_the_line_does_not_show_or_write_stays_silent(raw: str) -> None:
    assert guard.check(raw) is None


def _reader() -> dict:
    """The namespace of the reader the guard itself runs, to move its bounds."""
    return guard.refuses.__globals__["patch"].__globals__


@pytest.mark.parametrize(
    ("bound", "raw"),
    [
        ("_BYTES", "git apply good.patch"),
        ("_BYTES", "xargs -a good.list rm"),
        ("_PACKED", "tar -xzf good.tgz"),
        ("MEMBERS", "tar -xzf good.tgz"),
    ],
)
@pytest.mark.usefixtures("repo")
def test_more_than_can_be_read_is_refused(monkeypatch: pytest.MonkeyPatch, bound: str, raw: str) -> None:
    monkeypatch.setitem(_reader(), bound, 0)
    assert guard.check(raw) == guard.REASON


@pytest.mark.usefixtures("repo")
def test_a_file_that_cannot_be_opened_is_passed_over(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_: object) -> None:
        raise PermissionError

    monkeypatch.setitem(_reader(), "open", refuse)
    assert guard.check("git apply bad.patch") is None
    assert guard.check("git apply bad.patch; rm AGENTS.md") == guard.REASON


@pytest.mark.parametrize(
    ("fault", "verdict"), [(subprocess.TimeoutExpired("git", 3), "refuse"), (FileNotFoundError("git"), None)]
)
@pytest.mark.usefixtures("repo")
def test_a_listing_that_takes_too_long_is_refused_and_one_that_cannot_run_is_not(
    monkeypatch: pytest.MonkeyPatch, fault: Exception, verdict: str | None
) -> None:
    def fail(*_: object, **__: object) -> None:
        raise fault

    monkeypatch.setattr(_reader()["subprocess"], "run", fail)
    assert guard.check("git checkout other -- .") == (guard.REASON if verdict else None)

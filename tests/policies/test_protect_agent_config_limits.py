"""protect-agent-config: what reading a source may cost, and which names in it count."""

from __future__ import annotations

import io
import os
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest
from policies import test_protect_agent_config_sources as sources

guard, repo, _patch, _tar, _zip = sources.guard, sources.repo, sources._patch, sources._tar, sources._zip


def _reader() -> dict:
    """The namespace of the reader the guard itself runs, to move its bounds."""
    return guard.refuses.__globals__["patch"].__globals__


def test_a_zip_beside_a_word_is_read_only_for_the_archive_unzip_is_given(repo: Path) -> None:
    _zip(repo / "dist.zip", "AGENTS.md")
    for raw in ("tar -xzf good.tgz -C dist", "unzip good.zip -d dist", "tar -xzf good.tgz dist", "unzip good.zip dist"):
        assert guard.check(raw) is None, raw
    assert guard.check("unzip dist") == guard.REASON


@pytest.mark.parametrize(
    ("bound", "raw"),
    [
        ("_TEXT", "git apply bad.patch"),
        ("_TEXT", "xargs -a bad.list rm"),
        ("_ARCHIVE", "tar -xzf bad.tgz"),
        ("_ARCHIVE", "unzip bad.zip"),
        ("_SECONDS", "git apply bad.patch"),
        ("_SECONDS", "tar -xzf bad.tgz"),
        ("_SECONDS", "git checkout other -- ."),
    ],
)
@pytest.mark.usefixtures("repo")
def test_past_the_budget_a_source_is_not_read_and_the_line_is_still_judged(
    monkeypatch: pytest.MonkeyPatch, bound: str, raw: str
) -> None:
    assert guard.check(raw) == guard.REASON
    monkeypatch.setitem(guard.begin.__globals__, bound, 0)
    assert guard.check(raw) is None
    assert guard.check(f"{raw}; rm AGENTS.md") == guard.REASON


def test_a_huge_sparse_file_is_refused_by_its_size_unopened(repo: Path) -> None:
    with (repo / "huge.tgz").open("wb") as out:
        out.truncate(20_000_000_000)
    assert guard.check("tar -xzf huge.tgz") is None
    assert guard.check("tar -xzf huge.tgz; echo x > AGENTS.md") == guard.REASON


def test_only_a_plain_file_is_read(repo: Path) -> None:
    os.mkfifo(repo / "pipe.patch")
    assert guard.check("git apply pipe.patch") is None


@pytest.mark.usefixtures("repo")
def test_a_file_that_cannot_be_opened_is_passed_over(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_: object) -> None:
        raise PermissionError

    monkeypatch.setitem(_reader(), "open", refuse)
    assert guard.check("git apply bad.patch") is None
    assert guard.check("git apply bad.patch; rm AGENTS.md") == guard.REASON


@pytest.mark.parametrize("fault", [subprocess.TimeoutExpired("git", 3), FileNotFoundError("git")])
@pytest.mark.usefixtures("repo")
def test_a_listing_that_does_not_finish_or_start_says_nothing(
    monkeypatch: pytest.MonkeyPatch, fault: Exception
) -> None:
    def fail(*_: object, **__: object) -> None:
        raise fault

    monkeypatch.setattr(_reader()["subprocess"], "run", fail)
    assert guard.check("git checkout other -- .") is None


@pytest.mark.parametrize(
    "body",
    [
        "diff --git a/q.sql b/q.sql\n--- a/q.sql\n+++ b/q.sql\n@@ -1,2 +1 @@\n--- AGENTS.md\n+++ AGENTS.md\n x\n",
        "From: t\nSubject: s\n\nrename to AGENTS.md\n--- AGENTS.md\n---\n x | 1 +\n\n" + _patch("app.py"),
    ],
    ids=["hunk", "mail"],
)
@pytest.mark.parametrize("command", ["git apply", "git am", "patch -p1 -i"])
def test_names_come_from_a_patch_header_only(repo: Path, body: str, command: str) -> None:
    (repo / "text.patch").write_text(body)
    assert guard.check(f"{command} text.patch") is None


@pytest.mark.parametrize(
    "header",
    [
        "diff --git a/x b/y\nrename from x\nrename to AGENTS.md\n",
        "diff --git a/AGENTS.md b/AGENTS.md\nold mode 100644\nnew mode 100755\n",
        "*** AGENTS.md\t2026-01-01\n--- AGENTS.md\t2026-01-02\n***************\n*** 1 ****\n! a\n--- 1 ----\n! b\n",
        "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n--- a/AGENTS.md\n+++ b/AGENTS.md\n@@ -1 +1 @@\n-a\n+b\n",
    ],
    ids=["rename", "mode", "context", "second-file"],
)
def test_a_name_in_a_header_still_counts(repo: Path, header: str) -> None:
    (repo / "head.patch").write_text(header)
    assert guard.check("patch -p1 < head.patch") == guard.REASON


@pytest.mark.parametrize(
    ("raw", "refused"),
    [
        ("git format-patch main..plain --stdout | git am", False),
        ("git format-patch -1 plain --stdout | git am -3", False),
        ("git format-patch --stdout plain~1 | git am", False),
        ("git format-patch main..other --stdout | git am", True),
        ("git format-patch -1 other --stdout | git am", True),
    ],
)
@pytest.mark.usefixtures("repo")
def test_a_piped_format_patch_is_judged_by_what_its_commits_change(raw: str, *, refused: bool) -> None:
    assert guard.check(raw) == (guard.REASON if refused else None)


@pytest.mark.parametrize(
    ("raw", "refused"),
    [
        ("tar -xzf bad.tgz --exclude=AGENTS.md", False),
        ("tar -xzf bad.tgz --exclude AGENTS.md", False),
        ("tar -xzf bad.tgz --exclude 'pkg/*'", False),
        ("tar -xzf bad.tgz --exclude=app.py", True),
        ("unzip bad.zip -x AGENTS.md", False),
        ("unzip bad.zip -x app.py", True),
        ("unzip bad.zip -x app.py -d /srv/unpack", False),
        ("tar -xzf bad.tgz --owner root", True),
        ("tar -xzf bad.tgz --strip-components 1", True),
        ("tar -xzf bad.tgz --strip-components=2", False),
        ("tar -xzf good.tgz --owner bad.tgz", False),
        ("tar -x --file bad.tgz", True),
        ("tar -xzfbad.tgz", True),
        ("patch -p 1 < bad.patch", True),
        ("patch -F 3 -p1 < bad.patch", True),
        ("patch -p 1 -i bad.patch", True),
        ("git apply -p 1 bad.patch", True),
    ],
)
@pytest.mark.usefixtures("repo")
def test_excluded_members_and_option_values_are_read_as_such(raw: str, *, refused: bool) -> None:
    assert guard.check(raw) == (guard.REASON if refused else None)


@pytest.mark.parametrize(
    "raw", ["patch -p2 < deep.patch", "git apply -p2 deep.patch", "tar -xf deep.tar --strip-components=1"]
)
def test_a_folder_the_strip_level_removes_does_not_count(repo: Path, raw: str) -> None:
    (repo / "deep.patch").write_text(_patch(".claude/notes.txt"))
    with tarfile.open(repo / "deep.tar", "w") as out:
        out.addfile(tarfile.TarInfo(".claude/notes.txt"), io.BytesIO(b""))
    assert guard.check(raw) is None
    assert guard.check(raw.replace("-p2", "-p1").replace(" --strip-components=1", "")) == guard.REASON


def test_a_file_named_twice_is_counted_once(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(guard.begin.__globals__, "_TEXT", (repo / "good.patch").stat().st_size)
    assert guard.check("git apply good.patch good.patch") is None


@pytest.mark.usefixtures("repo")
def test_a_file_whose_size_cannot_be_asked_is_not_read(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(_: str) -> int:
        raise OSError

    monkeypatch.setattr(guard.begin.__globals__["os"].path, "getsize", fail)
    assert guard.check("git apply bad.patch") is None


def test_a_listing_stops_when_the_time_is_up(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    budget = guard.begin.__globals__
    monkeypatch.setitem(budget, "_SECONDS", -1)
    budget["begin"](reading=True)
    with budget["Timed"](repo / "bad.tgz") as held, pytest.raises(TimeoutError):
        held.read(1)


def test_a_damaged_archive_is_judged_by_what_it_listed(repo: Path) -> None:
    with tarfile.open(repo / "cut.tar", "w") as out:
        for name in ("AGENTS.md", "rest"):
            info = tarfile.TarInfo(name)
            info.size = 4096
            out.addfile(info, io.BytesIO(bytes(4096)))
    os.truncate(repo / "cut.tar", 6000)
    assert guard.check("tar -xf cut.tar") == guard.REASON


def test_many_archives_share_one_budget(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    opened: list[str] = []
    real = zipfile.is_zipfile
    for n in range(5):
        _tar(repo / f"many{n}.tgz", "app.py")
    monkeypatch.setattr(_reader()["zipfile"], "is_zipfile", lambda p: opened.append(p) or real(p))
    monkeypatch.setitem(guard.begin.__globals__, "_ARCHIVE", (repo / "many0.tgz").stat().st_size * 2)
    assert guard.check("; ".join(f"tar -xzf many{n}.tgz" for n in range(5))) is None
    assert len(opened) <= 2 * 3  # two archives in the budget, in each view of the line

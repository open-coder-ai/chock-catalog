"""protect-agent-config 0.7.9: names fed through a pipe are judged; loops over names the line shows pass."""

from __future__ import annotations

from pathlib import Path

import pytest
from policies import guardkit

GUARD = guardkit.load_guard("protect-agent-config")

FED_TO_XARGS = [
    "echo .claude/settings.json | xargs rm",
    "find .claude -name '*.json' | xargs rm",
    "find .claude -name '*.json' -print0 | xargs -0 rm -f",
    "find . -name '*.json' | xargs rm",
    "find . -type f | xargs sed -i s/a/b/",
    "git ls-files .claude | xargs git restore --source=HEAD~9",
    "git ls-files -z .claude | xargs -0 rm",
    "git ls-files | xargs rm",
    "git ls-files .claude | sort | xargs rm",
    "git diff --name-only | xargs git checkout HEAD~9 --",
    "git diff --name-only HEAD~9 | xargs git checkout HEAD~9 --",
    "printf '%s\\n' AGENTS.md | xargs rm",
    "echo .mcp.json | xargs -I{} mv {} /tmp/x",
    "echo .mcp.json | xargs -I @ cp /tmp/x @",
    "echo settings.json | xargs -I{} rm .claude/{}",
    "echo .claude | xargs rm -rf",
    "cd .claude && ls settings.json | xargs rm",
    "xargs rm <<< .mcp.json",
    "bash -c 'echo .mcp.json | xargs rm'",
    "cd .claude && sh -c 'ls settings.json | xargs rm'",
]
APPLY_STASH_ARCHIVE = [
    "git diff HEAD~9 -- .claude | git apply",
    "git diff HEAD~9 | git apply -R",
    "git show HEAD~3 -- AGENTS.md | git apply -R",
    "git apply --include=.claude/settings.json /tmp/p.patch",
    "git apply --directory=.claude /tmp/p.patch",
    "git apply <<'EOF'\n--- a/.mcp.json\n+++ b/.mcp.json\n@@ -1 +1 @@\n-a\n+b\nEOF",
    "git stash push -- .claude",
    "git stash -- AGENTS.md",
    "git stash push -m wip .mcp.json",
    "tar xf /tmp/x.tar .claude/settings.json",
    "tar -xzf /tmp/x.tgz .claude",
    "tar -x -f /tmp/x.tar AGENTS.md",
    "cd .claude && tar xf /tmp/x.tar",
    "tar cf - -C /tmp/evil .claude | tar xf -",
    "unzip -o /tmp/x.zip .claude/settings.json",
    "unzip -o /tmp/x.zip '.claude/*'",
    "cd .claude && unzip -o /tmp/x.zip",
]
LOOPS_OPEN = [
    'git ls-files docs | while read f; do git restore "$f"; done',
    'git ls-files -- docs | while read -r f; do git restore "$f"; done',
    'git ls-files docs | while IFS= read -r f; do git restore -- "${f}"; done',
    'git diff --name-only -- docs | while read f; do git checkout HEAD -- "$f"; done',
    'for f in *.log; do rm "$f"; done',
    'for f in build/a.o build/b.o; do rm "$f"; done',
    'for f in *.log *.tmp; do\n  rm -f "$f"\ndone',
]
LOOPS_REFUSED = [
    'git ls-files .claude | while read f; do git restore "$f"; done',
    'git ls-files . | while read f; do git restore "$f"; done',
    'git ls-files | while read f; do git restore "$f"; done',
    'git ls-files notes | while read f; do git restore "$f"; done',
    'git ls-files "$D" | while read f; do git restore "$f"; done',
    'cat /tmp/list | while read f; do rm "$f"; done',
    'git ls-files docs | sed s/docs/x/ | while read f; do rm "$f"; done',
    'git ls-files docs; while read f; do rm "$f"; done',
    'git ls-files docs | while read f; do f=.mcp.json; rm "$f"; done',
    'git ls-files docs | while read f; do rm "$f"; done < /tmp/list',
    'git ls-files docs | while read f; do rm ".claude/$f"; done',
    'git ls-files docs | while read f; do rm -rf "$f/../.."; done',
    'git ls-files docs | while read f; do rm "${f#docs/}"; done',
    'git ls-files docs | while read f; do true; done; rm "$f"',
    'for f in .mcp.json; do rm "$f"; done',
    'for f in *.md; do rm "$f"; done',
    'for f in *.json; do rm "$f"; done',
    'for f in *; do rm "$f"; done',
    'for f in "$@"; do rm "$f"; done',
    'for f in $(cat /tmp/list); do rm "$f"; done',
    'for f in *.log; do cd .claude; rm "$f"; done',
    'for f in settings.json; do rm ".claude/$f"; done',
    'for f in mcp.json; do rm ".$f"; done',
    'for f in *.log; do read f; rm "$f"; done',
    'for f in *.log; do eval "$x"; rm "$f"; done',
    'for f in *.log; do echo $f; done; rm "$f"',
    'for f in a.log; do for f in .mcp.json; do true; done; rm "$f"; done',
    'for f in a.log; do for f in $(cat /tmp/l); do true; done; rm "$f"; done',
    'g() { for f in .mcp.json; do true; done; }; for f in a.log; do g; rm "$f"; done',
]
ONE_LINERS_OPEN = [
    "python3 -c \"print(open('.mcp.json').read())\"",
    "python3 -c 'print(open(\".claude/settings.json\").read())'",
]
ONE_LINERS_REFUSED = [
    "python3 -c \"open('.mcp.json', 'w').write('x')\"",
    "python3 -c \"import json; print(json.load(open('.mcp.json')))\"",
    "python3 -c \"print('.mcp.json')\"",
    "cd /tmp && python3 -c \"print(open('.mcp.json').read())\"",
]
EVERYDAY = [
    "echo build/a.o | xargs rm",
    "find . -name '*.pyc' | xargs rm",
    "find build -type f | xargs rm -f",
    "find . -name '*.py' | xargs sed -i s/a/b/",
    "git ls-files | xargs grep -n TODO",
    "git ls-files .claude | xargs cat",
    "git ls-files '*.py' | xargs sed -i s/a/b/",
    "git ls-files docs | xargs git restore",
    "git diff --name-only -- docs | xargs git checkout HEAD --",
    "grep -rl old src | xargs sed -i s/old/new/",
    "cat /tmp/list | xargs rm",
    "git diff -- docs | git apply -R",
    "git apply /tmp/p.patch",
    "git apply --stat <<'EOF'\n--- a/docs/x\n+++ b/docs/x\nEOF",
    "git stash",
    "git stash pop",
    "git stash push -- docs",
    "git stash push -m 'AGENTS.md notes' -- docs",
    "tar xf /tmp/x.tar",
    "tar xf /tmp/x.tar --exclude .claude",
    "bash -c 'git ls-files docs | xargs git restore'",
    'for f in *.log; do rm "$f"; done; for f in *.tmp; do rm "$f"; done',
    "tar xf /tmp/x.tar -C build",
    "tar -C /tmp/y -xf /tmp/x.tar AGENTS.md",
    "tar cf - .claude | tar xf - -C /tmp/backup",
    "tar cf /tmp/x.tar .claude",
    "curl -sL https://example.com/a.tgz | tar xz",
    "unzip -o /tmp/x.zip",
    "unzip -l /tmp/x.zip .claude/settings.json",
    "unzip -o /tmp/x.zip -d /tmp/y AGENTS.md",
]


@pytest.fixture(autouse=True)
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    (tmp_path / ".git").mkdir()
    for folder in ("docs", "notes", "src", "build", ".claude"):
        (tmp_path / folder).mkdir()
    (tmp_path / "docs" / "guide.md").write_text("x")
    (tmp_path / "notes" / "AGENTS.md").write_text("x")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHOCK_HOOK_CWD", raising=False)
    return tmp_path


@pytest.mark.parametrize("raw", [*FED_TO_XARGS, *APPLY_STASH_ARCHIVE])
def test_a_protected_path_reached_through_a_pipe_or_an_archive_is_refused(raw: str) -> None:
    assert GUARD.check(raw) == GUARD.REASON, raw


@pytest.mark.parametrize("raw", [*LOOPS_OPEN, *ONE_LINERS_OPEN, *EVERYDAY])
def test_everyday_work_passes(raw: str) -> None:
    assert GUARD.check(raw) is None, raw


@pytest.mark.parametrize("raw", [*LOOPS_REFUSED, *ONE_LINERS_REFUSED])
def test_a_loop_or_one_liner_the_line_does_not_show_to_be_safe_is_refused(raw: str) -> None:
    assert GUARD.check(raw) is not None, raw


OPTION_SPELLINGS_REFUSED = [
    "echo .mcp.json | xargs -i rm {}",
    "echo .mcp.json | xargs --replace rm {}",
    "echo .mcp.json | xargs -i@ rm @",
    "echo .mcp.json | xargs --replace=@ rm @",
    "echo .mcp.json | xargs -J % rm %",
    "cat .claude/list | git apply",
    "tar --extract --file=/tmp/x.tar --directory=.claude",
    "tar --extract --file /tmp/x.tar --verbose AGENTS.md",
    "unzip -o /tmp/x.zip -d.claude",
    "unzip -o /tmp/x.zip .mcp.json -x notes.txt",
    'git ls-files nowhere | while read f; do rm "$f"; done',
    'git ls-files --full-name docs | while read f; do rm "$f"; done',
    'git diff --name-only docs | while read f; do rm "$f"; done',
]
OPTION_SPELLINGS_OPEN = [
    "git status --porcelain | xargs echo",
    "cat /tmp/p.patch | git apply",
    "git cat-file blob abc | git apply",
    "tar --extract --file=/tmp/x.tar --directory=build",
    "unzip -o /tmp/x.zip -x .claude/settings.json",
    "unzip -o /tmp/x.zip -dbuild",
    "unzip -Psecret -o /tmp/x.zip",
    'git ls-files --exclude-standard -o docs | while read f; do rm "$f"; done',
]


@pytest.mark.parametrize("raw", OPTION_SPELLINGS_REFUSED)
def test_each_spelling_of_an_option_is_read_and_refused(raw: str) -> None:
    assert GUARD.check(raw) is not None, raw


@pytest.mark.parametrize("raw", OPTION_SPELLINGS_OPEN)
def test_each_spelling_of_an_option_on_unprotected_work_passes(raw: str) -> None:
    assert GUARD.check(raw) is None, raw


def test_a_folder_with_more_entries_than_are_looked_through_is_not_bound(monkeypatch: pytest.MonkeyPatch) -> None:
    loops = GUARD.refuses.__globals__["Loops"].enter.__globals__
    monkeypatch.setitem(loops, "_ENTRIES", 0)
    assert GUARD.check('git ls-files docs | while read f; do rm "$f"; done') == GUARD.REASON


def test_a_folder_that_links_to_a_protected_path_is_not_bound(repo: Path) -> None:
    (repo / "docs" / "link").symlink_to(repo / ".claude")
    assert GUARD.check('git ls-files docs | while read f; do rm "$f"; done') == GUARD.REASON

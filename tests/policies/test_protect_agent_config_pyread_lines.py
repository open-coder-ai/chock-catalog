"""protect-agent-config 0.8.1: the edges of the line reader and of the read-only subset behind test_protect_agent_config_pyread."""

from __future__ import annotations

from pathlib import Path

import pytest
from policies import guardkit

GUARD = guardkit.load_guard("protect-agent-config")
LINES = guardkit.load_guard("protect-agent-config", "pathread")
PY = guardkit.load_guard("protect-agent-config", "pathpy")

S = "/work/clone/.claude/settings.json"
READ = f"print(open('{S}').read())"


@pytest.fixture(autouse=True)
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    (tmp_path / ".git").mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHOCK_HOOK_CWD", raising=False)
    return tmp_path


@pytest.mark.parametrize(
    "raw",
    [
        f'python3 -c "print(open(\\"{S}\\").read())"',
        f"python3 -c \"print(open('{S}').read())\\\n\"",
        f'ls 2>&1; python3 -c "{READ}"\n\npython3 -c "{READ}" |\nhead',
        f"python3 <<-EOF\n\t{READ}\n\tEOF",
        f'python3 <<"EOF"\n{READ}\nEOF',
        f'cat <<EOF | head\nplain\nEOF\npython3 -c "{READ}"',
        f'.venv/bin/python -I -c "{READ}"',
        f".venv/bin/python -I - <<'EOF'\n{READ}\nEOF",
    ],
)
def test_a_read_on_a_line_the_guard_follows_passes(raw: str) -> None:
    assert GUARD.check(raw) is None, raw


@pytest.mark.parametrize(
    "raw",
    [
        f'python3 -c "{READ}" &',
        f'python3 -c "{READ}',
        f"python3 -c '{READ}",
        f'python3 -c "{READ}"; ; ls',
        f'; python3 -c "{READ}"',
        f'python3 -c "{READ}" >',
        f'python3 -c "{READ}" > ""',
        f'python3 -c "{READ}" > $F',
        f'python3 -c "{READ}" <<< x',
        f'python3 -c "{READ}" <<$E\nE',
        f'python3 -c "{READ}" <<E',
        f"python3 - <<'EOF'\n{READ}",
        f"python3 - <<EOF\n{READ} # \\\nEOF",
        f"python3 -c \"{READ}\"; cat <<'E'",
        f'python3 -c "{READ}" $(ls)',
        f'python3 -c "{READ}" \'a',
        f'python3 -c "{READ}" <(ls)',
        f'X=1 python3 -c "{READ}"',
        f'"python3 x" -c "{READ}"; ex""port A; python3 -c "{READ}"',
        f'> {S} python3 -c "print(1)"',
        "python3 -c",
        f'python3 -c "{READ}";;',
        f'python3 -c "{READ}" ;& ls',
        f'python3 -c "{READ}" <> f',
    ],
)
def test_a_line_the_reader_does_not_follow_is_left_as_it_is(raw: str) -> None:
    assert LINES.lifted(raw) == raw, raw


def test_only_the_words_and_the_here_document_go() -> None:
    line = f"cd x && python3 - <<'EOF' 2>&1 | head\n{READ}\nEOF\nls"
    assert LINES.lifted(line) == "cd x && true   2>&1 | head\nls"
    assert LINES.unread(line) is None
    writes = "python3 -c \"open('x','w')\" > out"
    assert LINES.lifted(writes) == writes
    assert LINES.unread(writes) == "true   > out"


@pytest.mark.parametrize(
    ("script", "expected"),
    [
        ("import sys\nfor line in sys.stdin:\n    sys.stdout.write(line)", True),
        ("from sys import argv, stderr\nprint(argv, file=stderr)", True),
        ("import os.path as p\nprint(p.join('a', 'b'))", True),
        ("from pathlib import Path\nprint(Path.home(), Path.cwd())", True),
        ("x = 'a'.replace('a', 'b')", True),
        ("class A:\n    pass", False),
        ("import sys\nsys.stdout.close()", False),
        ("import sys\nsys.path.append('x')", False),
        ("from pathlib import Path\nPath.unlink('x')", False),
        ("from pathlib import Path\nx = [Path]", False),
        ("from pathlib import Path\nprint(type(Path('a')))", False),
        ("x = a.replace(*b)", False),
        ("x = a.replace('b', count=1)", False),
        ("import os\ndel os", False),
        ("from os import remove", False),
        ("from os import *", False),
        ("from . import json", False),
        ("import socket", False),
        # one name, two imports: which one it holds at run time is not shown by the tree
        ("from pathlib import Path as s\nif 0:\n    from sys import stdin as s\nx = s", False),
        ("from sys import argv as a\nfrom pathlib import Path as a", False),
        ("from os import path\nif 0:\n    from json import loads as path", False),
        ("import os.path\nimport os\nprint(os.sep)", True),
        ("# -*- coding: utf-7 -*-\nprint(1)", False),
        ("\n# vim: set fileencoding=rot13 :\nprint(1)", False),
    ],
)
def test_the_widened_subset(script: str, expected: bool) -> None:
    assert PY.only_reads(script, argv=False) is expected, script


def test_words_after_the_code_need_the_code_to_read_them() -> None:
    assert PY.only_reads("import sys\nprint(sys.argv[1])", argv=True)
    assert PY.only_reads("from sys import argv\nprint(argv[1])", argv=True)
    assert not PY.only_reads("print(1)", argv=True)


def test_a_protected_name_printed_as_its_own_text_is_not_a_read() -> None:
    assert not PY.only_reads("print('.mcp.json')", argv=False)
    assert not PY.only_reads("import sys\nsys.stdout.write('a ' + '.mcp.json')", argv=False)
    assert PY.only_reads("print(open('.mcp.json').read())", argv=False)

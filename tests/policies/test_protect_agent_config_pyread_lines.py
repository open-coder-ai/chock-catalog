"""protect-agent-config 0.8.1: the edges of the line reader and of the read-only subset behind test_protect_agent_config_pyread."""

from __future__ import annotations

from pathlib import Path

import pytest
from policies import guardkit

GUARD = guardkit.load_guard("protect-agent-config")
LINES = guardkit.load_guard("protect-agent-config", "pathread")
PY = guardkit.load_guard("protect-agent-config", "pathproof")

S = "/work/clone/.claude/settings.json"
READ = f"print(open('{S}').read())"


@pytest.fixture(autouse=True)
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    (tmp_path / ".git").mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHOCK_HOOK_CWD", raising=False)
    monkeypatch.setenv("CHOCK_TOOL", "bash")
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
        # a shell that reads a quoted string another way, and a here-document on a descriptor other than the script's
        f"python3 -c \"{READ}\"; echo 'a\\'",
        f"python3 2<<'EOF'\n{READ}\nEOF",
        f"python3 - 3<<'EOF'\n{READ}\nEOF",
        # a here-document or a redirection on a line with no command words is not the next line's
        f"<<'EOF'\n{READ}\nEOF\npython3",
        f"ls\n<<'EOF'\n{READ}\nEOF\npython3 -",
        f'> out\npython3 -c "{READ}"',
        # the shell may put a file name where an unquoted pattern stands, up to and in the code word
        "python3 -c x*2",
        "python3 -c x?",
        "python3 -c a[0]",
        "python3 -c 'x=1'*",
    ],
)
def test_a_line_the_reader_does_not_follow_is_left_as_it_is(raw: str) -> None:
    assert LINES.lifted(raw) == raw, raw


@pytest.mark.parametrize(
    "raw",
    [
        'python3 -c "import sys; print(open(sys.argv[1]).read())" /tmp/*.json',
        f'ls *.py [ab]?; python3 -c "{READ}"',
        f'python3 -c "print(1) # *?["; python3 -c "{READ}"',
    ],
)
def test_a_pattern_after_the_code_or_in_another_command_is_followed(raw: str) -> None:
    assert LINES.lifted(raw) != raw, raw


def test_a_very_long_line_is_left_as_it_is() -> None:
    script = "x=1\n" * 4000
    line = "; ".join([f'python3 -c "{script}"'] * 20)
    assert LINES.lifted(line) == line
    assert LINES.unread(line) is None
    assert GUARD.check(f"{line}; rm {S}") == GUARD.REASON
    short = f'python3 -c "{READ}"'
    assert LINES.lifted(short + " #" + "x" * (20000 - len(short) - 2)) != short
    longer = short + " #" + "x" * (20000 - len(short) - 1)
    assert LINES.lifted(longer) == longer


def test_only_the_words_and_the_here_document_go() -> None:
    line = f"cd x && python3 - <<'EOF' 2>&1 | head\n{READ}\nEOF\nls"
    assert LINES.lifted(line) == "cd x && true   2>&1 | head\nls"
    assert LINES.unread(line) is None
    writes = "python3 -c \"open('x','w')\" 2>&1 | head"
    assert LINES.lifted(writes) == writes
    assert LINES.unread(writes) == "true   2>&1 | head"


@pytest.mark.parametrize(
    "tail",
    [" > out", " | sh", " | xargs rm", " | tee out"],
)
def test_python_whose_output_the_shell_uses_keeps_the_old_words(tail: str) -> None:
    assert LINES.unread("python3 -c \"open('x','w')\"" + tail) is None
    raw = f"python3 -c \"print('{S}')\"{tail}"
    assert GUARD.check(raw) not in (None, GUARD.UNREAD), raw


DEEP_CODE = {
    "attributes": "x = a" + ".b" * 1500,
    "additions": "print(" + "+".join(["'a'"] * 1500) + ")",
}


@pytest.mark.parametrize("code", DEEP_CODE.values(), ids=DEEP_CODE)
@pytest.mark.parametrize(
    "frame",
    ['python3 -c "{c}"', 'python3 -I -c "{c}"', "python3 - <<'EOF'\n{c}\nEOF", "python3 -I - <<'EOF'\n{c}\nEOF"],
)
def test_code_too_deep_to_prove_leaves_the_rest_of_the_line_judged(code: str, frame: str) -> None:
    raw = frame.replace("{c}", code)
    assert GUARD.check(raw + f"\nrm {S}") == GUARD.REASON
    assert GUARD.check(f"rm {S}; " + raw) == GUARD.REASON


@pytest.mark.parametrize("error", [RecursionError, MemoryError])
def test_a_proof_that_runs_out_takes_nothing_from_the_line(error: type, monkeypatch: pytest.MonkeyPatch) -> None:
    def runs_out(_script: str, **_flags: bool) -> bool:
        raise error

    monkeypatch.setattr(LINES, "only_reads", runs_out)
    raw = f'python3 -c "{READ}"'
    assert LINES.lifted(raw) == raw
    assert LINES.unread(raw) is None


@pytest.mark.parametrize("tool", ["powershell", "pwsh"])
def test_a_line_another_shell_reads_is_not_taken_apart(tool: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CHOCK_TOOL", tool)
    raw = f'python3 -c "{READ}"'
    assert LINES.lifted(raw) == raw
    assert LINES.unread("python3 -c \"open('x','w')\"") is None


def test_without_a_named_shell_a_powershell_line_is_not_taken_apart(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CHOCK_TOOL")
    raw = f'Get-ChildItem; python3 -c "{READ}"'
    assert LINES.lifted(raw) == raw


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
        # Python ends a line at a lone carriage return too, and a coding line counts wherever it could be one
        ("\r# coding: rot13\nprint(1)", False),
        ("x = 1\r\nprint(x)", False),
        ("print(1)\x0c", False),
        ("x = 1\n\n# encoding=rot13", False),
        ("print(1)\nif 1:\n\tprint(open('a', encoding='utf-8').read())  # text", True),
    ],
)
def test_the_widened_subset(script: str, expected: bool) -> None:
    assert PY.only_reads(script, argv=False) is expected, script


def test_words_after_the_code_need_the_code_to_read_them() -> None:
    assert PY.only_reads("import sys\nprint(sys.argv[1])", argv=True)
    assert PY.only_reads("from sys import argv\nprint(argv[1])", argv=True)
    assert not PY.only_reads("print(1)", argv=True)


OLD = guardkit.load_guard("protect-agent-config", "pathpy")


# The older single-command check keeps the json-only subset: the wider one belongs to the line reader alone.
@pytest.mark.parametrize(
    "script",
    [
        "import sys; print(sys.argv)",
        "import os; print(os.listdir('.'))",
        "from pathlib import Path; print(Path('a').read_text())",
        "\r# coding: rot13\nprint(1)",
        "# coding: rot13\nprint(1)",
        "print(1)\x0c",
        "print(open('a').read())  # \\",
        "print('a\\n')",
    ],
)
def test_the_older_check_takes_json_only_and_text_the_shell_leaves_alone(script: str) -> None:
    assert OLD.read_only("python3", ["-I", "-"], [script]) is False, script
    assert OLD.inline("python3", ["-I", "-c", script]) is None, script
    assert OLD.one_liner("python3", ["-c", script]) is None, script


def test_the_older_check_still_takes_what_it_took() -> None:
    script = "from json import loads\nimport json\nprint(loads(open('a').read()), json.dumps(1))"
    assert OLD.read_only("python3", ["-I", "-"], [script])


@pytest.mark.parametrize(
    "raw",
    [
        f"python3 -I -c \"import os; print(open('{S}').read())\"",
        f"python3 -I - <<'EOF'\nimport sys; print(open('{S}').read())\nEOF",
        f"python3 -I - <<EOF\nprint(open('{S}').read()) \\\n\nEOF",
    ],
)
def test_the_older_check_alone_passes_no_more_than_it_did(raw: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CHOCK_TOOL", "powershell")
    assert GUARD.check(raw) is not None, raw


@pytest.mark.parametrize("tail", [" \\", " # \\\nprint(1)", " + '\\\n'"])
def test_an_unquoted_here_document_with_a_backslash_is_left_as_it_is(tail: str) -> None:
    raw = f"python3 - <<EOF\n{READ}{tail}\nEOF"
    assert LINES.lifted(raw) == raw, raw


@pytest.mark.parametrize(
    "frame",
    ['python3 -c "{c}"', 'python3 -I -c "{c}"', "python3 - <<'EOF'\n{c}\nEOF", "python3 -I - <<'EOF'\n{c}\nEOF"],
)
@pytest.mark.parametrize("tool", ["bash", "powershell"])
def test_a_very_long_script_is_not_proved(frame: str, tool: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CHOCK_TOOL", tool)
    long = "x=1\n" * 25000
    raw = frame.replace("{c}", long)
    assert GUARD.check(raw + f"\nrm {S}") == GUARD.REASON
    assert not PY.only_reads(long, argv=False)
    assert not OLD.read_only("python3", ["-I", "-"], [long])


def test_the_length_limit_is_on_the_script() -> None:
    assert PY.only_reads("#" * 20000, argv=False)
    assert not PY.only_reads("#" * 20001, argv=False)


def test_a_protected_name_printed_as_its_own_text_is_not_a_read() -> None:
    assert not PY.only_reads("print('.mcp.json')", argv=False)
    assert not PY.only_reads("import sys\nsys.stdout.write('a ' + '.mcp.json')", argv=False)
    assert PY.only_reads("print(open('.mcp.json').read())", argv=False)

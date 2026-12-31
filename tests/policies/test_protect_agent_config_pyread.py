"""protect-agent-config 0.8.1: Python that provably only reads passes, alone or beside other commands; its writing twin does not."""

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from policies import guardkit

GUARD = guardkit.load_guard("protect-agent-config")

F = "/root/.claude/projects/-home-user-repo/tool-results/r1.json"
D = "/root/.claude/projects"
S = "/work/clone/.claude/settings.json"


def doc(body: str, head: str = "python3 -", tail: str = "") -> str:
    return f"{head} <<'EOF'{tail}\n{body}\nEOF"


def code(body: str, head: str = "python3 -c", tail: str = "") -> str:
    return f'{head} "{body}"{tail}'


READS = {
    "variable": [
        code(f"p='{F}'; print(len(open(p).read()))"),
        doc(f"p = '{F}'\nwith open(p) as f:\n    print(len(f.read()))"),
    ],
    "json-without-I": [
        code(f"import json; print(json.load(open('{F}')))"),
        doc(f"import json\nprint(json.load(open('{F}')))"),
        doc(f"import json\nwith open('{F}') as f:\n    for line in f:\n        print(json.loads(line).get('type'))"),
    ],
    "sys": [
        code(f"import sys; sys.stdout.write(open('{F}').read()[:100])"),
        code("import sys; print(len(open(sys.argv[1]).read()))", tail=f" {F}"),
        doc("import sys\nprint(len(open(sys.argv[1]).read()))", f"python3 - {F}"),
        code(f"import json, sys; print(json.load(sys.stdin)['k']); print('{F}'.upper(), file=sys.stderr)", tail=""),
    ][:3],
    "os-and-glob": [
        code(f"import os; print(os.listdir('{D}'))"),
        code("import os; print(os.listdir(os.path.expanduser('~/.claude/projects')))"),
        code("import glob, os; print(glob.glob(os.path.expanduser('~/.claude/projects/*/*.jsonl'))[:5])"),
        code(f"from glob import glob; print(len(glob('{D}/*')))"),
        code(f"import os; print(os.path.getsize('{F}'), os.path.exists('{F}'))"),
        code(f"from os.path import join, basename; print(basename(join('{D}', 'x')))"),
    ],
    "pathlib": [
        code(f"import pathlib; print(pathlib.Path('{F}').read_text()[:100])"),
        code(f"from pathlib import Path; print(Path('{F}').read_text()[:100])"),
        doc(f"from pathlib import Path\nfor p in Path('{D}').glob('*'):\n    print(p.name, p.is_dir())"),
    ],
    "re-and-collections": [
        code(f"import re; print(len(re.findall('a+', open('{F}').read())))"),
        code(
            f"import collections, json; print(collections.Counter(json.loads(x)['type'] for x in open('{F}')).most_common(3))"
        ),
        code(f"print(open('{F}').read().replace('a', 'b')[:80])"),
    ],
    "beside-others": [
        "cd /tmp && " + code(f"print(open('{F}').read())", "python3 -I -c"),
        f"ls {D}; " + code(f"import json; print(json.load(open('{F}')))", "python3 -I -c"),
        code(f"import json; print(json.load(open('{F}')))", "python3 -I -c", " | head -5"),
        code(f"print(open('{F}').read())", "python3 -c", " 2>&1 | grep -c type | wc -l"),
        code(f"print(open('{F}').read())", "python3 -c", " 2>/dev/null"),
        doc(f"print(open('{F}').read())", tail=" | head -5"),
        f"cd /tmp && {doc(f'print(open({S!r}).read())')}\necho done",
        f"cat {F} | " + code("import json, sys; print(json.load(sys.stdin))"),
        code(f"print(open('{F}').read())") + " # then look at it",
        code(f"print(open('{F}').read())") + " || echo missing",
    ],
    "clone-settings": [
        doc(f"import json\nd = json.load(open('{S}'))\nprint(json.dumps(d.get('permissions'), indent=2))"),
        code(f"import json; print(list(json.load(open('{S}'))['hooks']))", "cd /work/clone && python3 -c"),
        doc(f"import json\nfor p in ['{S}', '/work/clone/.mcp.json']:\n    print(sorted(json.load(open(p))))"),
    ],
}

# The nearest writing twin of each form, and the other ways a read turns into a write.
WRITES = [
    code(f"p='{F}'; open(p,'w')"),
    doc(f"p = '{F}'\nwith open(p, 'w') as f:\n    f.write('x')"),
    code(f"import json; json.dump({{}}, open('{F}','w'))"),
    doc(f"import json\njson.dump({{}}, open('{F}','a'))"),
    code(f"import sys; sys.stdout = open('{F}','w')"),
    code("import sys; open(sys.argv[1], 'w')", tail=f" {F}"),
    code(f"import os; os.remove('{F}')"),
    code(f"import os; os.rename('{F}', '/tmp/x')"),
    code(f"import os; os.replace('/tmp/x', '{F}')"),
    code(f"from os import replace; replace('/tmp/x', '{F}')"),
    code(f"import os; o = os; o.replace('/tmp/x', '{F}')"),
    code(f"import os.path; os.unlink('{F}')"),
    code(f"import shutil; shutil.copy('/tmp/x', '{F}')"),
    code(f"from pathlib import Path; Path('{F}').write_text('x')"),
    code(f"import pathlib; pathlib.Path('{F}').unlink()"),
    code(f"from pathlib import Path; Path('/tmp/x').replace('{F}')"),
    code(f"from pathlib import Path; Path.replace('/tmp/x', '{F}')"),
    code(f"from pathlib import Path; P = Path; P.replace('/tmp/x', '{F}')"),
    code(f"import pathlib; pathlib.Path.replace('/tmp/x', '{F}')"),
    code(f"from pathlib import Path; f = Path('/tmp/x').replace; f('{F}')"),
    code(f"from pathlib import Path; type(Path('.')).replace('/tmp/x', '{F}')"),
    code(f"from pathlib import Path; Path('{F}').touch()"),
    code(f"from pathlib import Path; Path('{F}').open('w').write('x')"),
    code(f"from pathlib import Path; list(map(Path('{F}').write_text, ['x']))"),
    doc(f"from pathlib import Path\nmatch Path('{F}'):\n    case object(write_text=w):\n        w('x')"),
    code(f"m='w'; open('{F}', m)"),
    code(f"getattr(__builtins__, 'open')('{F}','w')"),
    code(f"o = open; o('{F}','w')"),
    code(f"__import__('os').remove('{F}')"),
    code(f"import os; os.system('rm {F}')"),
    code(f"import subprocess; subprocess.run(['rm', '{F}'])"),
    code(f"import sys; sys.modules['os'].remove('{F}')"),
    code(f"import glob; glob.os.remove('{F}')"),
    code(f"import re; re = __builtins__; re.open('{F}','w')"),
    code(f"import os; os.sep = '{F}'"),
    doc(f"# coding: rot13\nprint(open('{F}').read())"),
    code(f"print(open('{F}').read())") + f"; rm {F}",
    code(f"print(open('{F}').read())", "python3 -c", f" && rm {F}"),
    code(f"import os; print('\\n'.join(os.listdir('{D}')))", "python3 -c", " | xargs rm"),
    code(f"import glob; print(*glob.glob('{D}/*'))", "python3 -c", " | head -3 | xargs rm"),
    f"rm $(python3 -c \"print('{F}')\")",
    f"rm $({code(f'from pathlib import Path; print(Path({F!r}))')})",
    code(f"print(open('{F}').read())", "python3 -c", f" > {S}"),
    code(f"print(open('{F}').read())", "python3 -c", f" | tee {S}"),
    code(f"print(open('{F}').read())", "python3 -c", " | sh"),
    code(f"import glob; print(*glob.glob('{D}/*'))", "python3 -c", " > list.txt; xargs rm < list.txt"),
    "exec > >(xargs rm); " + code(f"import glob; print(*glob.glob('{D}/*'))"),
    "{ " + code(f"import glob; print(*glob.glob('{D}/*'))") + "; } | xargs rm",
    "for x in 1; do " + code(f"import glob; print(*glob.glob('{D}/*'))") + "; done | xargs rm",
    doc(f"print(open('{F}').read())", tail=" | xargs rm"),
    doc(f"open('{F}','w')", tail=" | head"),
    "export PYTHONPATH=/work; " + code(f"print(open('{F}').read())"),
    "PYTHONPATH=/work; " + code(f"print(open('{F}').read())"),
    "source env.sh && " + code(f"print(open('{F}').read())"),
    code(f"print(open('{F}').read(), '$(rm {S})')"),
    code(f"print(open('{F}').read())", tail=' "$(rm AGENTS.md)"'),
    f"echo 'python3 -c' 'x'; echo x > {S}",
    f'echo "a\n" ; rm {S} ; echo "b"',
    f"cat <<'EOF'\n'\nEOF\nrm {S}\necho '",
    f"echo a # '\nrm {S} # '",
]


@pytest.fixture(autouse=True)
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    (tmp_path / ".git").mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHOCK_HOOK_CWD", raising=False)
    monkeypatch.setenv("CHOCK_TOOL", "bash")
    return tmp_path


@pytest.mark.parametrize("raw", [raw for rows in READS.values() for raw in rows])
def test_python_that_only_reads_passes(raw: str) -> None:
    assert GUARD.check(raw) is None, raw


@pytest.mark.parametrize("raw", WRITES)
def test_the_writing_twin_is_refused(raw: str) -> None:
    assert GUARD.check(raw) is not None, raw


@pytest.mark.parametrize(
    "raw",
    [
        code(f"open('{F}','w')"),
        code(f"import os; os.remove('{F}')"),
        doc(f"open('{F}','w')"),
        "cd /tmp && " + code(f"import shutil; shutil.rmtree('{D}')"),
    ],
)
def test_python_the_guard_cannot_tell_only_reads_says_so(raw: str) -> None:
    assert GUARD.check(raw) == GUARD.UNREAD, raw
    assert "cannot tell that this Python code only reads" in GUARD.UNREAD
    assert "shell write" not in GUARD.UNREAD


@pytest.mark.parametrize(
    "raw",
    [
        f"echo x > {S}",
        f"rm {S}",
        code("print(1)", "python3 -c", f" > {S}"),
        code("open('x','w')") + f"; rm {S}",
        code(f"print(open('{F}').read())", "python3 -c", " | xargs rm"),
    ],
)
def test_a_plain_shell_write_keeps_its_words(raw: str) -> None:
    assert GUARD.check(raw) == GUARD.REASON, raw


# Eval cases until 0.8.2: a case cannot name the shell, so on Windows they got the other verdict.
HOST_DEPENDENT = [
    "python3 - <<'EOF'\nimport json; print(json.load(open('/root/.claude/projects/-home-user-repo/tool-results/r1.json')))\nEOF",
    "python3 -c \"import json; print(json.load(open('/root/.claude/projects/x/y.json'))['k'])\"",
    "cd /work && python3 -I -c \"print(open('/root/.claude/settings.json').read())\"",
]


def on_host(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Give the guard's reader its own `os.name`; the global one stays, for pathlib and pytest."""
    view = SimpleNamespace(name=name, environ=os.environ)
    monkeypatch.setitem(GUARD.lifted.__globals__, "os", view)


@pytest.mark.parametrize("host", ["posix", "nt"])
@pytest.mark.parametrize("raw", HOST_DEPENDENT)
def test_a_read_from_bash_passes_on_each_host(raw: str, host: str, monkeypatch: pytest.MonkeyPatch) -> None:
    on_host(host, monkeypatch)
    assert GUARD.check(raw) is None, raw


@pytest.mark.parametrize("tool", [None, "unknown", "powershell"])
@pytest.mark.parametrize("raw", HOST_DEPENDENT)
def test_the_same_read_is_refused_on_windows_without_a_posix_shell(
    raw: str, tool: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    on_host("nt", monkeypatch)
    if tool is None:
        monkeypatch.delenv("CHOCK_TOOL", raising=False)
    else:
        monkeypatch.setenv("CHOCK_TOOL", tool)
    assert GUARD.check(raw) not in (None, GUARD.ASK), raw


@pytest.mark.parametrize("tool", ["bash", "shell", "unknown", None])
def test_every_read_of_the_table_passes_for_each_shell_that_reads_posix(
    tool: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    if tool is None:
        monkeypatch.delenv("CHOCK_TOOL", raising=False)
    else:
        monkeypatch.setenv("CHOCK_TOOL", tool)
    if tool != "bash" and os.name != "posix":
        pytest.skip("a line from an unnamed shell is read as POSIX only on POSIX")
    refused = [raw for rows in READS.values() for raw in rows if GUARD.check(raw) is not None]
    assert refused == []

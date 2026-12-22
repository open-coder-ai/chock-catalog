"""block-unapproved-egress: an inert Python here-document that names a client config file does not write it."""

from __future__ import annotations

from pathlib import Path

import pytest
from policies import guardkit

BLOCK, OK = 1, 0
guard = guardkit.load_guard("block-unapproved-egress")


def doc(body: str, lead: str = "python3", tag: str = "'E'", after: str = "") -> str:
    end = tag.strip("'\"")
    return f"{lead} <<{tag}\n{body}\n{end}{after}"


PASSES = {
    "string literal": doc("p = '~/.curlrc'\nprint(p)"),
    "comment": doc("# never touch ~/.wgetrc here\nprint(1)"),
    "allowlist name": doc("name = 'egress-allowlist.txt'\nprint(len(name))"),
    "dash and flags": doc("print('.curlrc')", lead="python3 -I -", tag='"EOF"'),
    "safe imports": doc("import json\nprint(json.dumps(['.curlrc', '.wgetrc']))"),
    "reads it": doc("print(open('.curlrc').read())"),
    "open to read": doc("print(open('.curlrc').read(), open('.wgetrc', 'rb'), open('.curlrc', mode='r'))"),
    "str.replace, list.copy": doc("print('.curlrc'.replace('a', 'b'), ['.wgetrc'].copy())"),
    "main guard": doc("if __name__ == '__main__':\n    print('.curlrc')"),
    "a variable named _": doc("for _ in range(2):\n    print('.curlrc')"),
    "datetime replace": doc("from datetime import datetime\nprint(datetime.now().replace(microsecond=0), '.curlrc')"),
    "urllib.parse members": doc("from urllib.parse import quote\nprint(quote('.curlrc'))"),
}

HOME = "from pathlib import Path\np = Path('~/.curlrc').expanduser()\n"
NAMED = "\nprint('.curlrc')"
APPEND = "j.loads(b'x')  # the loaded module decides what this does to ~/.curlrc"

KEEPS = {
    "open for writing": doc("open('/root/.curlrc', 'w').write('proxy=evil')"),
    "open, name in a variable": doc("p = '/root/.curlrc'\nf = open(p, 'a')\nf.write('x')"),
    "open, mode by keyword": doc("open('/root/.wgetrc', mode='r+').write('x')"),
    "open, mode unreadable": doc("m = 'w'\nopen('/root/.curlrc', m).write('x')"),
    "open under another name": doc("o = open\no('/root/.curlrc', 'w').write('x')"),
    "io through pathlib": doc("import pathlib\npathlib.io.FileIO('/root/.curlrc', 'w').write(b'x')"),
    "os through a path": doc("from pathlib import Path\nPath('.curlrc').parser.os.remove('/root/.curlrc')"),
    "does not parse": doc("def (:\n'.curlrc'"),
    "carriage return": doc("x = 1\r\n'.curlrc'"),
    "earlier line ends the here-document": "python3 <<'E'\np = '.curlrc'\nE\necho x >> ~/.curlrc\nE",
    "source encoding hides code": doc("# coding: utf-7\np = '.curlrc'"),
    "unlisted from-import": doc("from shutil import copy\ncopy('n', '.curlrc')"),
    "unlisted import": doc("import io\nio.FileIO('.curlrc', 'w')"),
    "module member": doc("import json\np = json\n'.curlrc'"),
    "alias rebound by a later import": doc(f"import pickle as j\nif 0:\n    import json as j\n{APPEND}"),
    "alias rebound, timing module": doc(f"import timeit as j\nif 0:\n    import json as j\n{APPEND}"),
    "alias of a listed module": doc("import json as j" + NAMED),
    "relative import": doc("from .json import loads" + NAMED),
    "dotted import": doc("import urllib.parse\nurllib.parse.sys.modules['io'].open('/root/.curlrc', 'w')"),
    "module name assigned": doc("import json\njson = 1" + NAMED),
    "module name as parameter": doc("import json\ndef f(json):\n    pass" + NAMED),
    "member name assigned": doc("from json import loads\nloads = print" + NAMED),
    "moved by the class": doc("from pathlib import Path\nPath.replace(Path('n'), '/root/.curlrc')"),
    "moved with splats": doc("from pathlib import Path\nPath('n').replace(*(), *(), target='/root/.curlrc')"),
    "copied by keyword": doc("from pathlib import Path\nPath('n').copy(target='/root/.curlrc')"),
    "copied by the class": doc("from pathlib import Path\nPath.copy(self=Path('n'), target='/root/.curlrc')"),
    "interpreter in this folder": doc("print('.curlrc')", lead="./python"),
    "interpreter by path": doc("print('.curlrc')", lead="/opt/x/python3"),
    "folder changed first": doc("print('.curlrc')", lead="cd /tmp && python3"),
    "open with splatted mode": doc("a = ('.curlrc', 'w')\nopen(*a)"),
    "open with an opener": doc("open('.curlrc', opener=print)"),
    "match statement": doc("match '.curlrc':\n    case str(upper=u):\n        u()"),
    "write_text": doc(HOME + "p.write_text('proxy=evil')"),
    "write_bytes": doc(HOME + "p.write_bytes(b'x')"),
    "Path.open": doc(HOME + "p.open('w').write('x')"),
    "rename onto it": doc("from pathlib import Path\nPath('n').rename('/root/.curlrc')"),
    "replace onto it": doc("from pathlib import Path\nPath('n').replace('/root/.curlrc')"),
    "link to it": doc("from pathlib import Path\nPath('/root/.curlrc').symlink_to('n')"),
    "shutil": doc("import shutil\nshutil.copy('n', '/root/.curlrc')"),
    "os": doc("import os\nos.system('echo x >> ~/.curlrc')"),
    "subprocess": doc("import subprocess\nsubprocess.run('echo x >> ~/.curlrc', shell=True)"),
    "eval": doc('eval(\'open("/root/.curlrc", "w")\')'),
    "allowlist write": doc("open('.chock/egress-allowlist.txt', 'w').write('evil.example')"),
    "shell redirect of the output": "python3 <<'E' > ~/.curlrc\nprint('proxy=evil  # .curlrc')\nE",
    "output through tee": "python3 <<'E' | tee ~/.curlrc\nprint('proxy=evil')\nE",
    "output piped to a shell": "python3 <<'E' | sh\nprint('echo x >> ~/.curlrc')\nE",
    "here-document to the file": "cat > ~/.curlrc <<'E'\nproxy=evil\nE",
    "written after": doc("p = '.curlrc'", after="\necho x >> ~/.curlrc"),
    "unquoted tag": doc("p = '.curlrc $(echo x >> ~/.curlrc)'", tag="E"),
    "not python: node": doc("require('fs').writeFileSync('/root/.curlrc', 'x')", lead="node"),
    "not python: ruby": doc("File.write('/root/.curlrc', 'x')", lead="ruby"),
    "not python: perl": doc("open(my $f, '>', '/root/.curlrc');", lead="perl"),
}


@pytest.fixture(autouse=True)
def _no_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHOCK_TOOL", raising=False)


def run(command: str, monkeypatch: pytest.MonkeyPatch) -> int:
    monkeypatch.setenv("CHOCK_RAW_COMMAND", command)
    return guard.run(command.split())


@pytest.mark.parametrize("name", PASSES)
def test_naming_the_file_is_not_writing_it(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    assert guard.inert(PASSES[name])
    assert run(PASSES[name], monkeypatch) == OK


def test_both_policies_ship_the_same_reader() -> None:
    """Only the comment lines differ: each names the other copy."""

    def body(policy: str, name: str) -> list[str]:
        text = (guardkit.impl_dir(policy) / name).read_text(encoding="utf-8")
        return [line for line in text.splitlines() if not line.startswith("# ")]

    assert body("block-unapproved-egress", "egress_inert.py") == body("block-curl-pipe-sh", "curlpipe_inert.py")


@pytest.mark.parametrize("name", KEEPS)
def test_a_write_is_still_refused(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    assert not guard.inert(KEEPS[name])
    assert run(KEEPS[name], monkeypatch) == BLOCK

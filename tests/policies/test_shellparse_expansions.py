"""The command reader and the shell's grammar: quoted text, here-documents, redirect targets, trap and coproc."""

from __future__ import annotations

import sys

import pytest
from policies import guardkit

POLICIES = guardkit.policies_with_shellparse()


@pytest.fixture(params=POLICIES, ids=POLICIES)
def sp(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("CHOCK_TOOL", raising=False)
    return guardkit.load_shellparse(request.param)


def names(sp, raw: str) -> list[str]:
    """What the line runs apart from itself; the line's own reading is test_shellparse.py's."""
    return [c.name for c in sp.added(raw) if c.name]


RUN = [
    ('v="x $(mark a)"', ["mark"]),
    ('echo "a `mark` b"', ["mark"]),
    ('echo "$(echo "x y"; mark ")")"', ["echo", "mark"]),
    ('echo "$(echo "$(mark)")"', ["echo", "mark"]),
    ('echo "`echo \\`mark\\``"', ["echo", "mark"]),
    ('echo a > "$(mark)"', ["mark"]),
    ("echo `echo \\`mark\\``", None),
    ("v=`echo \\`mark\\``", None),
    ("echo `echo \\`echo \\\\\\`mark\\\\\\`\\``", None),
    ("`echo \\`mark\\``", None),
    ("echo `a` b `echo \\`mark\\``", None),
    ('cat <<<"$(mark)"', ["mark"]),
    ('<<<"$(mark)"', ["mark"]),
    ('a=("$(mark)" b)', ["mark"]),
    ('echo "${v:-$(mark)}"', ["mark"]),
    ('echo "$((1 + $(mark)))"', ["mark"]),
    ('echo "$((a[$((1))] + $(mark)))"', ["mark"]),
    ('echo "$((mark); (echo))"', ["mark", "echo"]),
    ('echo "$((mark) && (echo))"', ["mark", "echo"]),
    ('echo "$(case x in x) mark ;; esac)"', ["case", "mark", "esac"]),
    ('echo "$(case x in (x) mark ;; esac; (echo))"', ["case", "x", "mark", "esac", "echo"]),
    ('echo "$(if true; then case x in x) mark ;; esac; fi)"', None),
    ('echo "$(echo case) $(mark)"', ["echo", "mark"]),
    ('echo "$(mark # )\n)"', ["mark"]),
    ("cat <<EOF\n$(mark) 'q' \"\nEOF", ["mark"]),
    ("cat <<EOF\n`mark`\nEOF", ["mark"]),
    ("cat <<-EOF\n\t$(mark)\n\tEOF", ["mark"]),
    ("<<EOF\n$(mark)\nEOF", ["mark"]),
    ('echo "$(cat <<EOF\n)"\nEOF\nmark)"', ["cat", "mark"]),
    ('echo "$(cat <<EOF\n$(mark)\nEOF)"', ["cat", "mark"]),
    ('echo "$(cat <<-EOF\n\tx\n\tEOF)" ; mark', ["cat"]),
    ('cd a && echo "$(mark)"; cd b', ["mark"]),
    ('v="$(cd a && mark)"; echo', ["cd", "mark"]),
    ("trap 'mark a' EXIT", ["mark"]),
    ("trap -- 'mark' INT TERM", ["mark"]),
    ("coproc mark a", ["mark"]),
    ("bash -c 'echo \"$(mark)\"'", ["mark"]),
]


@pytest.mark.parametrize(("raw", "expected"), RUN)
def test_what_bash_runs_is_read(sp, raw: str, expected: list[str] | None) -> None:
    assert "mark" in [c.name for c in sp.commands(raw)]
    if expected is not None:
        assert names(sp, raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "echo '$(mark) `mark`'",
        'echo "\\$(mark) \\`mark\\`"',
        "cat <<'EOF'\n$(mark) `mark`\nEOF",
        'cat <<"EOF"\n$(mark)\nEOF',
        "cat <<\\EOF\n$(mark)\nEOF",
        "cat <<EOF\n\\$(mark) \\`mark\\`\nEOF",
        'echo "$((mark + 1))" "$((mark << 2))"',
        "echo $'$(mark)'",
        "trap - INT",
        "trap '' TERM",
        "trap mark",
        "trap -p mark INT",
        "trap 'mark \"$x\"' EXIT",
        "trap 'mark `date`' EXIT",
        'trap "mark \\$x" EXIT',
    ],
)
def test_text_is_not_read_as_a_command(sp, raw: str) -> None:
    assert "mark" not in names(sp, raw)


def test_the_word_keeps_the_text_it_had(sp) -> None:
    cmd = sp.commands("git commit -m \"a $(mark 'b c') d\"")[0]
    assert cmd.args == ["commit", "-m", "a $(mark 'b c') d"]


def test_a_substitution_sees_the_values_bound_before_it(sp) -> None:
    found = sp.commands('p=x; echo "$(mark "$p")"; p=y')
    assert [c.env["p"] for c in found if c.name == "mark"] == ["x"]
    assert [c.name for c in sp.commands('a="$(mark)" tool')] == ["tool", "mark"]


def test_powershell_escapes_stay_text(sp, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CHOCK_TOOL", "powershell")
    for raw in ('echo "\\$(mark)"', 'echo "`$(mark)"', "cat <<\\EOF\n$(mark)\nEOF"):
        assert "mark" not in names(sp, raw), raw
    assert "mark" in names(sp, 'echo "$(mark)"')


@pytest.mark.parametrize(
    "raw",
    [
        'echo "$(mark',
        'echo "`mark',
        'echo "$(echo "$(mark',
        "cat <<EOF\n$(mark\nEOF",
        "cat <<EOF\n`mark\nEOF",
        'echo "$(cat <<EOF\nx\n" ; mark',
        'echo "$((1 + $(mark',
    ],
)
def test_what_cannot_be_read_to_the_end_is_split_crudely(sp, raw: str) -> None:
    assert "mark" in " ".join(f"{c.name} {' '.join(c.args)}" for c in sp.commands(raw))


def test_a_script_past_the_depth_limit_is_still_split(sp) -> None:
    deep = "mark"
    for _ in range(9):
        deep = f'echo "$({deep})"'
    assert "mark" in " ".join(f"{c.name} {' '.join(c.args)}" for c in sp.commands(deep))
    piped = "cat <<EOF\n$(mark)\nEOF"
    for _ in range(4):
        piped = f"eval {shell_quoted(piped)}"
    assert "mark" in names(sp, piped)


def shell_quoted(text: str) -> str:
    return "'" + text.replace("'", "'\\''") + "'"


@pytest.mark.parametrize(
    "raw",
    [
        'echo "' + "$(x)" * 4000 + '"',
        "echo " + '"$(x)" ' * 2800,
        'echo "' + "$(" * 1000 + "x" + ")" * 1000 + '"',
        'echo "' + "$((" * 1000 + "1" + "))" * 1000 + '"',
        "cat <<EOF\n" + "$(x) `y`\n" * 2000 + "EOF",
        "cat <<EOF\n" + "$(" * 8000,
        'echo "$(' * 2500,
    ],
    ids=["repeated", "words", "nested", "sums", "lines", "open", "quoted-open"],
)
def test_a_long_line_is_read_without_a_recursion_error(sp, raw: str) -> None:
    assert sp.commands(raw)


def test_the_substitutions_of_a_here_document_body(sp) -> None:
    expand = sys.modules[f"{sp.__name__}.expand"]
    assert expand.substitutions("a $(mark 1) 'b `mark 2`' \\$(no)") == ["mark 1", "mark 2"]
    assert expand.substitutions("open $(mark") == ["open $(mark"]


@pytest.mark.parametrize(
    "raw",
    ['echo "a $(mark) b" > f; x=1 git -C a status', "cat <<\\EOF\n$(mark)\nEOF\nls", 'echo "$(mark; cd a)"; rm b'],
)
def test_the_lines_own_commands_come_first_and_unchanged(sp, raw: str) -> None:
    own = sys.modules[f"{sp.__name__}.parse"].commands(raw)
    assert sp.commands(raw)[: len(own)] == own
    assert sp.commands(raw)[len(own) :] == sp.added(raw)

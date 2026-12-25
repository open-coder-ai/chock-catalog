"""The command reader and the shell's grammar: quoted text, here-documents, redirect targets, trap and coproc."""

from __future__ import annotations

import pytest
from policies import guardkit

POLICIES = guardkit.policies_with_shellparse()


@pytest.fixture(params=POLICIES, ids=POLICIES)
def sp(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("CHOCK_TOOL", raising=False)
    return guardkit.load_shellparse(request.param)


def names(sp, raw: str) -> list[str]:
    return [c.name for c in sp.commands(raw)]


RUN = [
    ('v="x $(mark a)"', ["mark"]),
    ('echo "a `mark` b"', ["mark", "echo"]),
    ('echo "$(echo "x y"; mark ")")"', ["echo", "mark", "echo"]),
    ('echo "$(echo "$(mark)")"', ["mark", "echo", "echo"]),
    ('echo "`echo \\`mark\\``"', ["echo", "mark", "echo"]),
    ('echo a > "$(mark)"', ["mark", "echo"]),
    ("echo `echo \\`mark\\``", None),
    ("v=`echo \\`mark\\``", None),
    ("echo `echo \\`echo \\\\\\`mark\\\\\\`\\``", None),
    ("`echo \\`mark\\``", None),
    ("echo `a` b `echo \\`mark\\``", None),
    ('cat <<<"$(mark)"', ["mark", "cat"]),
    ('<<<"$(mark)"', ["mark"]),
    ('a=("$(mark)" b)', ["mark"]),
    ('echo "${v:-$(mark)}"', ["mark", "echo"]),
    ('echo "$((1 + $(mark)))"', ["mark", "echo"]),
    ('echo "$((a[$((1))] + $(mark)))"', ["mark", "echo"]),
    ('echo "$((mark); (echo))"', ["mark", "echo", "echo"]),
    ('echo "$((mark) && (echo))"', ["mark", "echo", "echo"]),
    ('echo "$(case x in x) mark ;; esac)"', ["case", "mark", "esac", "echo"]),
    ('echo "$(case x in (x) mark ;; esac; (echo))"', ["case", "x", "mark", "esac", "echo", "echo"]),
    ('echo "$(if true; then case x in x) mark ;; esac; fi)"', None),
    ('echo "$(echo case) $(mark)"', ["echo", "mark", "echo"]),
    ('echo "$(mark # )\n)"', ["mark", "echo"]),
    ("cat <<EOF\n$(mark) 'q' \"\nEOF", ["mark", "cat"]),
    ("cat <<EOF\n`mark`\nEOF", ["mark", "cat"]),
    ("cat <<-EOF\n\t$(mark)\n\tEOF", ["mark", "cat"]),
    ("<<EOF\n$(mark)\nEOF", ["mark"]),
    ('echo "$(cat <<EOF\n)"\nEOF\nmark)"', ["cat", "mark", "echo"]),
    ('echo "$(cat <<EOF\n$(mark)\nEOF)"', ["mark", "cat", "echo"]),
    ('echo "$(cat <<-EOF\n\tx\n\tEOF)" ; mark', ["cat", "echo", "mark"]),
    ('cd a && echo "$(mark)"; cd b', ["cd", "mark", "echo", "cd"]),
    ('v="$(cd a && mark)"; echo', ["echo", "cd", "mark"]),
    ("trap 'mark a' EXIT", ["trap", "mark"]),
    ("trap -- 'mark' INT TERM", ["trap", "mark"]),
    ("coproc mark a", ["coproc", "mark"]),
    ("bash -c 'echo \"$(mark)\"'", ["mark", "echo"]),
]


@pytest.mark.parametrize(("raw", "expected"), RUN)
def test_what_bash_runs_is_read(sp, raw: str, expected: list[str] | None) -> None:
    found = names(sp, raw)
    assert "mark" in found
    if expected is not None:
        assert found == expected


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
    cmd = sp.commands("git commit -m \"a $(mark 'b c') d\"")[-1]
    assert cmd.args == ["commit", "-m", "a $(mark 'b c') d"]


def test_a_substitution_sees_the_values_bound_before_it(sp) -> None:
    found = sp.commands('p=x; echo "$(mark "$p")"; p=y')
    assert [c.env["p"] for c in found if c.name == "mark"] == ["x"]
    assert names(sp, 'a="$(mark)" tool') == ["mark", "tool"]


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
    assert sp.substitutions("a $(mark 1) 'b `mark 2`' \\$(no)") == ["mark 1", "mark 2"]
    assert sp.substitutions("open $(mark") == ["open $(mark"]

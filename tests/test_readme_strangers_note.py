"""The README keeps the note on a stranger's code, with its three points, after Install."""

from __future__ import annotations

from pathlib import Path

README = Path(__file__).resolve().parents[1] / "README.md"
POINTS = (
    "> - Know where the code comes from and what it is, before you start.",
    "> - Open it in a throwaway place, such as a container or a cloud session, not beside your own files and keys.",
    "> - Keep this plugin up to date.",
)


def test_readme_has_the_strangers_code_note() -> None:
    text = README.read_text(encoding="utf-8")
    install = text.split("\n## Install\n", 1)[1].split("\n## ", 1)[0]
    block = [line for line in install.splitlines() if line.startswith(">")]
    assert block, "no quoted block in the Install section"
    assert block[0].startswith(
        "> **Is it a stranger's code?** Take care before you use this plugin on it. "
        "Code you don't know can hold text and files made to trick tools and AI agents, not only people. "
    )
    for point in POINTS:
        assert point in block

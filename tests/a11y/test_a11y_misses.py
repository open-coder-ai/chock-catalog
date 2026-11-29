"""The Misses the manifest names stay true: each is a verdict the guard gives today, so a fix that closes one fails here."""

from __future__ import annotations

import check_a11y_rules as rules
import pytest

GUARD = rules.load_guard()


def _silent(before: str, after: str) -> bool:
    return not any(row["action"] in (GUARD.DENY, GUARD.WARN) for row in GUARD.evaluate(before, after))


@pytest.mark.parametrize("expression", ['{" "}', "{void 0}", "{false}", "{('')}"])
def test_a_constant_expression_that_names_nothing_is_not_judged(expression: str) -> None:
    assert _silent('<img src="/a.png" alt="Logo">', f'<img src="/a.png" alt={expression}>')


def test_one_wrapper_naming_two_inputs_that_each_lost_the_name_is_silent() -> None:
    before = '<Input label="Email" name="a"/><Input label="Email" name="b"/>'
    assert _silent(before, '<Field label="Email"><Input name="a"/><Input name="b"/></Field>')


def test_a_tooltip_text_prop_around_an_icon_is_read_as_a_name() -> None:
    before = '<button aria-label="Close"><svg></svg></button>'
    assert _silent(before, '<button><Tooltip text="Close"><svg></svg></Tooltip></button>')


@pytest.mark.parametrize("suffix", [".pug", ".j2", ".njk", ".twig", ".liquid", ".cshtml", ".jsp", ".md", ".mdx"])
def test_a_file_type_the_guard_does_not_read_is_not_a_markup_suffix(suffix: str) -> None:
    assert not f"page{suffix}".endswith(GUARD.MARKUP_SUFFIXES)

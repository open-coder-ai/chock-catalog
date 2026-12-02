"""compromised-package-ioc: PyPI agent-framework 1.26.1 and 1.26.2 are refused, 1.26.0 and 1.26.3 are not."""

from __future__ import annotations

import json

import pytest
from policies.iockit import keys

BAD = ("1.26.1", "1.26.2")
OK = ("1.26.0", "1.26.3")

FORMS = {
    "requirements.txt": "requests==2.32.3\nagent-framework=={v}\n",
    "pyproject.toml": '[project]\nname = "app"\ndependencies = ["agent-framework=={v}"]\n',
    "uv.lock": '[[package]]\nname = "agent-framework"\nversion = "{v}"\n',
    "poetry.lock": '[[package]]\nname = "agent-framework"\nversion = "{v}"\n',
    "pdm.lock": '[[package]]\nname = "agent-framework"\nversion = "{v}"\n',
    "Pipfile": '[packages]\nagent-framework = "=={v}"\n',
    "Pipfile.lock": json.dumps({"default": {"agent-framework": {"version": "=={v}"}}}),
}


def write(path: str, version: str) -> dict[str, str]:
    return {path: FORMS[path].replace("{v}", version)}


@pytest.mark.parametrize("version", BAD)
@pytest.mark.parametrize("path", list(FORMS))
def test_listed_release_is_refused(path: str, version: str) -> None:
    found = keys(write(path, version))
    assert found == [f"ioc|pypi|agent-framework|{version}"]


@pytest.mark.parametrize("version", OK)
@pytest.mark.parametrize("path", list(FORMS))
def test_neighbouring_release_is_allowed(path: str, version: str) -> None:
    found = keys(write(path, version))
    assert found == []


def test_name_spellings_resolve_to_the_package() -> None:
    spelled = keys({"requirements.txt": "Agent_Framework==1.26.1\n"})
    sibling = keys({"requirements.txt": "agent-framework-core==1.26.1\n"})
    assert spelled == ["ioc|pypi|agent-framework|1.26.1"]
    assert sibling == []

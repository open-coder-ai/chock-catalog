"""An asking gate's label says what the pinned engine does with its ask at turn end, per kind and client."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from agentseam import packaging
from chock import vendors
from chock.plugin import bundle_build
from gen_registry import LABEL_FORMATS, derive_labels
from trees import ROOT

#: One policy per gate kind, each made from a real manifest, with `action: ask` and a change it finds.
CLEAN = "def test_total():\n    assert total([1]) == 1\n    assert total([]) == 0\n"
CASES = {
    "content_regex": ("scan-secrets", {"content_pattern": "CHOCKPROBEWORD"}, "notes.py", "x = 'CHOCKPROBEWORD'\n"),
    "test_integrity": ("protect-test-integrity", {}, "tests/test_total.py", "def test_total():\n    total([1])\n"),
    "script": ("scan-suppression-markers", {}, "app.py", "import os  # nosec\n"),
}
#: The clients that show the person a turn-end warning, and those where the turn ends with nothing shown.
SHOWN = {"claude-code", "codex", "copilot"}


def _git(repo: Path, *args: str) -> None:
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run([shutil.which("git") or "git", *identity, *args], cwd=repo, check=True, capture_output=True)


@pytest.fixture(scope="module")
def policies(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("asking")
    for source, params, _, _ in CASES.values():
        folder = root / "base" / source
        shutil.copytree(ROOT / "base" / source, folder, ignore=shutil.ignore_patterns("evals", "__pycache__"))
        path = folder / "manifest.yaml"
        manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
        gate = manifest["hook"]["gate"]
        gate["action"] = "ask"
        gate.setdefault("params", {}).update(params)
        path.write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")
    return root


@pytest.fixture(scope="module")
def built(policies: Path) -> Path:
    out = policies / "out"
    command = [shutil.which("chock") or "chock", "plugin", "build", "--repo", str(policies)]
    command += ["--policies-dir", "base", "--format", "all", "--out-dir", str(out)]
    subprocess.run(command, check=True, capture_output=True, text=True)
    return out


@pytest.fixture(scope="module")
def labels(policies: Path) -> dict[str, dict]:
    return derive_labels(policies)


def _commands(node: object) -> list[str]:
    """Every gate command under one event of a hooks file, whatever key the client spells it with."""
    if isinstance(node, dict):
        own = [node[key] for key in ("command", "bash") if isinstance(node.get(key), str)]
        return own[:1] + [c for value in node.values() for c in _commands(value)]
    return [c for item in node for c in _commands(item)] if isinstance(node, list) else []


def _turn_end(package: Path, fmt: str, repo: Path) -> subprocess.CompletedProcess[str]:
    client = bundle_build.CLIENTS[fmt]
    hooks = json.loads((package / packaging.supports(client.package_agent, packaging.HOOKS)).read_text("utf-8"))
    hooks = hooks.get("hooks", hooks)
    event = vendors.stop_event(client.agent)
    [command] = [
        c for name, v in hooks.items() if name.lower() == event.lower() for c in _commands(v) if "--multi" in c
    ]
    roots = ("CLAUDE_PLUGIN_ROOT", "PLUGIN_ROOT", "CURSOR_PLUGIN_ROOT", "DEVIN_PLUGIN_ROOT")
    env = {**os.environ, **dict.fromkeys(roots, str(package))}
    payload = {"hook_event_name": event, "cwd": str(repo), "session_id": "s", "stop_hook_active": False}
    shell = [shutil.which("sh") or "sh", "-c", command]
    return subprocess.run(
        shell, cwd=repo, env=env, input=json.dumps(payload), capture_output=True, text=True, check=False
    )


@pytest.mark.parametrize(("key", "fmt"), LABEL_FORMATS)
@pytest.mark.parametrize("kind", CASES)
def test_a_turn_end_ask_warns_and_the_label_says_so(
    kind: str, key: str, fmt: str, request: pytest.FixtureRequest, tmp_path: Path
) -> None:
    policy, _, name, changed = CASES[kind]
    built, labels = request.getfixturevalue("built"), request.getfixturevalue("labels")
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(CLEAN, encoding="utf-8")
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "base")
    path.write_text(changed, encoding="utf-8")

    done = _turn_end(built / fmt / policy, fmt, tmp_path)

    assert done.returncode == 0, done.stderr
    assert '"block"' not in done.stdout and '"deny"' not in done.stdout, done.stdout
    assert ("systemMessage" in done.stdout) is (key in SHOWN), (done.stdout, done.stderr)
    says = labels[policy][key]["says"].lower()
    assert "refuses at turn end" not in says and "asks at turn end" not in says, says
    assert ("warns at turn end" if key in SHOWN else "shows nothing at turn end") in says, says

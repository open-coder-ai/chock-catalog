"""dockerfile-compose-security: dev-only compose services warn, and a remote ADD is judged on its ARG default (R13-6c)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from policies import dockerkit, scriptkit

POLICY, SCRIPT = "dockerfile-compose-security", "dockerfile-compose-security-gate.py"
mod = dockerkit.load()
PIN = "@sha256:" + "0" * 64
IMG = f"    image: a:1{PIN}\n"
PORT = '    ports:\n      - "5432:5432"\n'
CAP = "    cap_add:\n      - SYS_PTRACE\n"
BASE = f"FROM a:1{PIN}\n"


def tiers(path: str, text: str) -> dict[str, str]:
    found = mod.findings({"event": "commit", "repo_root": dockerkit.BARE, "writes": {path: text}})
    return {f["rule"]: f["tier"] for f in found}


@pytest.mark.parametrize(
    ("path", "body", "rule", "tier"),
    [
        ("compose.yaml", PORT, "cm-ports-all-interfaces", "ask"),
        ("compose.override.yaml", PORT, "cm-ports-all-interfaces", "ask"),
        ("docker-compose.override.yml", PORT, "cm-ports-all-interfaces", "ask"),
        ("compose.dev.yaml", PORT, "cm-ports-all-interfaces", "warn"),
        ("sub/Docker-Compose.Dev.YML", PORT, "cm-ports-all-interfaces", "warn"),
        ("compose.yaml", CAP, "cm-privileged-caps", "block"),
        ("compose.dev.yaml", CAP, "cm-privileged-caps", "warn"),
        ("compose.yaml", "    profiles: [debug]\n" + CAP, "cm-privileged-caps", "warn"),
        ("compose.yaml", "    profiles: []\n" + CAP, "cm-privileged-caps", "block"),
        ("compose.dev.yaml", "    cap_add:\n      - SYS_ADMIN\n", "cm-privileged-caps", "block"),
        ("compose.yaml", "    profiles: [x]\n    cap_add:\n      - ALL\n", "cm-privileged-caps", "block"),
        ("compose.dev.yaml", "    privileged: true\n", "cm-privileged-caps", "block"),
        ("compose.yaml", "    profiles: [x]\n    network_mode: host\n", "cm-host-namespaces", "block"),
        ("compose.override.yaml", "    volumes:\n      - /var/run/docker.sock:/s\n", "cm-docker-sock", "block"),
    ],
)
def test_dev_only_lowers_ports_and_caps_only(path: str, body: str, rule: str, tier: str) -> None:
    assert tiers(path, f"services:\n  app:\n{IMG}{body}")[rule] == tier


def test_exit_code_is_four_when_every_finding_warns(tmp_path: Path) -> None:
    text = f"services:\n  app:\n{IMG}    profiles: [x]\n{CAP}"
    writes = {"compose.yaml": text}
    code, _ = scriptkit.run_script(
        POLICY, SCRIPT, tmp_path, json.dumps({"event": "commit", "repo_root": str(tmp_path), "writes": writes})
    )
    assert code == 4


@pytest.mark.parametrize(
    ("prefix", "line", "refused"),
    [
        ("ARG U=https://example.com/a.tgz\n", "ADD ${U} /x\n", True),
        ("ENV U=https://example.com/a.tgz\n", "ADD $U /x\n", True),
        ("ARG U=https://example.com/a.tgz\n", "ADD --checksum=sha256:" + "0" * 64 + " ${U} /x\n", False),
        ("ARG U=local.tgz\n", "ADD ${U} /x\n", False),
        ("ARG U\n", "ADD ${U} /x\n", False),
    ],
)
def test_add_url_from_a_default_is_judged_on_the_default(prefix: str, line: str, refused: bool) -> None:
    found = mod.findings(
        {"event": "commit", "repo_root": dockerkit.BARE, "writes": {"Dockerfile": BASE + prefix + line + "USER 1000\n"}}
    )
    assert ({f["rule"] for f in found} == {"dk-add-remote"}) is refused


@pytest.mark.parametrize(
    "cap",
    [
        "SYS_MODULE",
        "SYS_RAWIO",
        "DAC_READ_SEARCH",
        "SYS_BOOT",
        "BPF",
        "PERFMON",
        "SYS_TIME",
        "MAC_ADMIN",
        "MAC_OVERRIDE",
        "NET_RAW",
        "CAP_BPF",
        "bpf",
    ],
)
@pytest.mark.parametrize("prefix", ["", "    profiles: [x]\n"])
def test_other_dangerous_caps_refuse_even_in_a_profiled_service(cap: str, prefix: str) -> None:
    body = f"{prefix}    cap_add:\n      - {cap}\n"
    assert tiers("compose.yaml", f"services:\n  app:\n{IMG}{body}")["cm-privileged-caps"] == "block"


def test_default_caps_are_silent() -> None:
    body = "    cap_add:\n      - CHOWN\n      - NET_BIND_SERVICE\n"
    assert "cm-privileged-caps" not in tiers("compose.yaml", f"services:\n  app:\n{IMG}{body}")


def test_refused_caps_table_names_the_four_old_and_ten_new_caps() -> None:
    data = Path(__file__).resolve().parents[2] / "base" / POLICY / "implementations" / "dkscan" / "data"
    refused = set(json.loads((data / "refused-caps.json").read_text(encoding="utf-8"))["caps"])
    debug = set(json.loads((data / "debug-caps.json").read_text(encoding="utf-8"))["caps"])
    assert {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE"} <= refused
    assert len(refused) == 14
    assert debug == {"SYS_PTRACE"}

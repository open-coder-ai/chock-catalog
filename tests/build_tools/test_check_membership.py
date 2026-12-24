"""tools/check_membership.py: every policy folder is listed once, and each seeded fault is reported."""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import check_membership as cm
import pytest
import yaml
from trees import ROOT, policy_dirs

GOOD = {
    "schema": 1,
    "chock": [
        {"id": "guard", "recommended": True},
        {"id": "extra", "recommended": False, "until_merged_into": "guard"},
    ],
    "chock-guidance": [{"id": "advice"}],
    "chock-scanners": [{"id": "scanner"}],
    "none": [{"id": "idle", "reason": "parked"}],
    "guidance_groups": [{"name": "habits", "description": "How to work.", "ids": ["advice"]}],
}


def _policy(root: Path, pid: str, **manifest: object) -> None:
    folder = root / "base" / pid
    folder.mkdir(parents=True, exist_ok=True)
    doc = {"id": pid, "lifecycle": {"status": "production"}} | manifest
    (folder / "manifest.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")


def _write(root: Path, doc: object) -> Path:
    (root / cm.MEMBERSHIP).parent.mkdir(exist_ok=True)
    (root / cm.MEMBERSHIP).write_text(yaml.safe_dump(doc), encoding="utf-8")
    return root


@pytest.fixture
def cat(tmp_path: Path) -> Path:
    """A catalog of five policies and the membership file that fits it."""
    for pid in ("guard", "extra", "advice", "scanner", "idle"):
        _policy(tmp_path, pid)
    return _write(tmp_path, GOOD)


def _doc() -> dict:
    return yaml.safe_load(yaml.safe_dump(GOOD))


def test_the_real_file_covers_every_policy_folder() -> None:
    """What CI runs: the real membership file against the real folders and manifests."""
    assert cm.problems(ROOT) == []
    doc = yaml.safe_load((ROOT / cm.MEMBERSHIP).read_text(encoding="utf-8"))
    listed = [e["id"] for name in (*cm.PLUGINS, cm.NONE) for e in doc[name]]
    assert sorted(listed) == sorted(p.name for p in policy_dirs(ROOT))


def test_a_fitting_file_passes_and_prints_labels_from_the_manifests(
    cat: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _policy(cat, "guard", lifecycle={"status": "draft"})
    assert cm.main(cat) == 0
    out = capsys.readouterr().out.splitlines()
    assert "| chock | guard | draft | yes |  |" in out
    assert "| chock | extra | production |  |  |" in out
    assert "| chock-guidance | advice | production |  | none |" in out
    assert "| chock | 2 | 1 | 1 | guard |" in out
    assert "| chock-guidance | 1 | 1 | 0 | none |" in out
    assert not any("idle" in line for line in out)


FAULTS: list[tuple[str, Callable[[dict], object], str]] = [
    ("missing", lambda d: d["none"].clear(), "idle: a policy folder missing from the file"),
    ("twice", lambda d: d["chock-scanners"].append({"id": "advice"}), "advice: listed 2 times"),
    (
        "unknown-id",
        lambda d: d["none"].append({"id": "ghost", "reason": "parked"}),
        "ghost: unknown id, no policy folder has it",
    ),
    (
        "recommended-outside-chock",
        lambda d: d["chock-scanners"][0].update(recommended=True),
        "chock-scanners: scanner: recommended is only for a chock member",
    ),
    (
        "recommended-not-said",
        lambda d: d["chock"][0].pop("recommended"),
        "chock: guard: recommended must be true or false",
    ),
    (
        "merged-into-non-member",
        lambda d: d["chock"][1].update(until_merged_into="scanner"),
        "chock: extra: until_merged_into names 'scanner', not another chock member",
    ),
    (
        "merged-into-itself",
        lambda d: d["chock"][1].update(until_merged_into="extra"),
        "chock: extra: until_merged_into names 'extra', not another chock member",
    ),
    (
        "unknown-reason",
        lambda d: d["none"][0].update(reason="boring"),
        "none: idle: unknown reason 'boring' (one of parked, client-setting, retired)",
    ),
    ("unknown-top-key", lambda d: d.update(extras=[]), "unknown top-level key: extras"),
    ("unknown-entry-key", lambda d: d["chock-guidance"][0].update(label="draft"), "advice: unknown key label"),
    ("schema", lambda d: d.update(schema=2), "schema must be 1"),
    ("not-a-list", lambda d: d.update(none={}), "none: must be a list"),
    ("no-id", lambda d: d["none"].append("idle"), "none: an entry must be a mapping with an id: 'idle'"),
    ("no-groups", lambda d: d.pop("guidance_groups"), "guidance_groups: must be a list"),
    (
        "group-not-a-mapping",
        lambda d: d["guidance_groups"].append("habits"),
        "guidance_groups: a group must be a mapping of name, description and ids: 'habits'",
    ),
    (
        "group-unknown-key",
        lambda d: d["guidance_groups"][0].update(label="x"),
        "guidance_groups: a group must be a mapping of name, description and ids: ",
    ),
    (
        "ids-not-a-list",
        lambda d: d["guidance_groups"][0].update(ids="advice"),
        "guidance_groups: habits: ids must be a list of policy ids",
    ),
    (
        "id-not-a-string",
        lambda d: d["guidance_groups"][0].update(ids=[["advice"]]),
        "guidance_groups: habits: ids must be a list of policy ids",
    ),
    ("ungrouped", lambda d: d["guidance_groups"][0].update(ids=[]), "advice: in no guidance group"),
    (
        "in-two-groups",
        lambda d: d["guidance_groups"].append({"name": "more", "description": "More.", "ids": ["advice"]}),
        "advice: in 2 guidance groups",
    ),
    (
        "twice-in-a-group",
        lambda d: d["guidance_groups"][0]["ids"].append("advice"),
        "advice: in 2 guidance groups",
    ),
    (
        "grouped-non-member",
        lambda d: d["guidance_groups"][0]["ids"].append("scanner"),
        "scanner: in a guidance group, but not a chock-guidance member",
    ),
    (
        "name-twice",
        lambda d: d["guidance_groups"].append({"name": "habits", "description": "More.", "ids": []}),
        "guidance_groups: habits: the name is used 2 times",
    ),
]


@pytest.mark.parametrize("name", ["Habits", "ha_bits", "ha bits", "-habits", "habits-", "a--b", "a" * 65, "", None, 7])
def test_a_group_name_that_is_not_a_skill_name_fails(cat: Path, name: object) -> None:
    doc = _doc()
    doc["guidance_groups"][0]["name"] = name
    assert cm.problems(_write(cat, doc)) == [
        f"guidance_groups: {name!r}: not a skill name (lower-case letters, digits and single hyphens, at most 64)"
    ]


@pytest.mark.parametrize("description", ["", "   ", "a" * 1025, None, 7])
def test_a_group_description_outside_its_length_fails(cat: Path, description: object) -> None:
    doc = _doc()
    doc["guidance_groups"][0]["description"] = description
    assert cm.problems(_write(cat, doc)) == ["guidance_groups: habits: description must be 1 to 1024 characters"]


@pytest.mark.parametrize(("name", "description"), [("a", "a"), ("a" * 64, "a" * 1024)], ids=["shortest", "longest"])
def test_a_group_at_the_limits_passes(cat: Path, name: str, description: str) -> None:
    doc = _doc()
    doc["guidance_groups"][0].update(name=name, description=description)
    assert cm.problems(_write(cat, doc)) == []


@pytest.mark.parametrize(("seed", "problem"), [f[1:] for f in FAULTS], ids=[f[0] for f in FAULTS])
def test_a_seeded_fault_fails(cat: Path, seed: Callable[[dict], object], problem: str) -> None:
    doc = _doc()
    seed(doc)
    assert any(problem in line for line in cm.problems(_write(cat, doc)))
    assert cm.main(cat) == 1


@pytest.mark.parametrize(
    "manifest",
    [
        {"hook": {"gate": {"action": "block"}}},
        {"hook": {"gate": {"action": "ask"}}},
        {"hook": {"gate": {}}},
        {"hook": {"gate": {"action": "warn"}, "command": "x"}},
        {"hook": {}},
        {"gate": {"action": "warn"}},
    ],
    ids=["blocks", "asks", "no-action", "another-hook", "empty-hook", "bare-gate"],
)
def test_an_advice_member_with_a_gate_that_is_not_a_warn_fails(cat: Path, manifest: dict) -> None:
    _policy(cat, "advice", **manifest)
    assert cm.problems(cat) == [
        "chock-guidance: advice: advice may only warn, and this has a hook or gate that is not a warn gate"
    ]
    assert cm.main(cat) == 1


def test_an_advice_member_may_warn_and_the_table_says_so(cat: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _policy(cat, "advice", hook={"gate": {"action": "warn"}})
    assert cm.main(cat) == 0
    assert "| chock-guidance | advice | production |  | warn |" in capsys.readouterr().out.splitlines()


def test_a_member_whose_manifest_has_no_label_fails(cat: Path) -> None:
    _policy(cat, "scanner", lifecycle=None)
    assert cm.problems(cat) == ["chock-scanners: scanner: its manifest status is None, not production or draft"]


def test_every_problem_is_listed_not_only_the_first(cat: Path, capsys: pytest.CaptureFixture[str]) -> None:
    doc = _doc()
    for _, seed, _problem in FAULTS[:4]:
        seed(doc)
    assert cm.main(_write(cat, doc)) == 1
    out = capsys.readouterr().out
    assert all(f[2] in out for f in FAULTS[:4])


def test_a_file_that_is_not_a_mapping_fails(cat: Path) -> None:
    assert cm.problems(_write(cat, [1])) == ["plugins/membership.yaml: must be a mapping"]


def test_the_script_runs_on_its_own() -> None:
    script = ROOT / "tools" / "check_membership.py"
    done = subprocess.run([sys.executable, script], capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stdout
    assert done.stdout.startswith("| plugin | policy | label | recommended |")

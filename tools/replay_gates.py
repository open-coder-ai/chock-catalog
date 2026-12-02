"""Replay a pack's commit gate over first-parent history: the gate spec, the replay context and the verdict count."""

from __future__ import annotations

from pathlib import Path
from types import ModuleType


def gate_spec(folder: Path, manifest: dict, engine: ModuleType) -> dict:
    """The commit gate the runtime would build from the manifest, or {"reason": ...}."""
    gate = (manifest.get("hook") or {}).get("gate")
    if not gate:
        return {"reason": "the pack declares no hook gate"}
    if "commit" not in gate.get("on", []):
        return {"reason": "the gate is not judged at commit"}
    if gate.get("kind") not in engine.KINDS:
        return {"reason": f"gate kind {gate.get('kind')!r} cannot be replayed from a commit"}
    params = dict(gate.get("params", {}))
    if "script" in params:
        params["script"] = str(folder / "implementations" / params["script"])
    paths = (manifest.get("applies_to") or {}).get("paths") or ()
    return {
        "replay": "gate",
        "kind": gate["kind"],
        "action": gate.get("action", "block"),
        "params": params,
        "paths": tuple(paths),
    }


def replay_context(engine: ModuleType, root: Path, spec: dict, at: tuple[str, str], cache: dict) -> object:
    """A gate context that judges commit `at[0]` against its first parent `at[1]`, as a pre-commit hook would."""
    sha, parent = at

    class Replay(engine.GateContext):
        def _range(self) -> list[str]:
            return [parent, sha]

        def _git(self, *args: str) -> str:
            if args not in cache:
                cache[args] = super()._git(*args)
            return cache[args]

        def staged_blob(self, path: str) -> str:
            return self._git("show", f"{sha}:{path}")

        def head_blob(self, path: str) -> str:
            return self._git("show", f"{parent}:{path}")

        committed_blob = head_blob

    return Replay(repo_root=root, scope=spec["paths"])


def items_of(result: object) -> list[dict]:
    """What a refusal names: a script's findings, else a content gate's matched paths, else its message."""
    if result.findings:
        return [
            {"path": f["path"], "line": f["line"], "rule": f.get("rule", ""), "message": f["message"]}
            for f in result.findings
        ]
    if result.matches:
        split = [m.partition(": ") for m in result.matches]
        return [{"path": path, "line": 0, "rule": "", "message": message} for path, _, message in split]
    return [{"path": "", "line": 0, "rule": "", "message": result.message}]


def measure_gate(root: Path, engine: ModuleType, spec: dict, history: list[tuple[str, str, str]]) -> dict:
    judged = errors = 0
    fires = []
    for sha, parent, subject in history:
        ctx = replay_context(engine, root, spec, (sha, parent), {})
        if not ctx.staged_paths():
            continue
        judged += 1
        result = engine.KINDS[spec["kind"]](ctx, spec["params"], "commit")
        verdict = engine._verdict(result, spec["action"])
        if verdict == "allow":
            continue
        if engine._UNDECIDED in result.message:
            errors += 1
        fires.append({"commit": sha, "subject": subject, "verdict": verdict, "items": items_of(result)})
    return {"status": "measured", "judged": judged, "fires": len(fires), "errors": errors, "details": fires}

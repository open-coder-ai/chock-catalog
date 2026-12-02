"""Replay a pack's `hook.script` event script (commit-msg, pre-commit) over history, as the installed git hook runs it."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from types import ModuleType

#: git's empty tree: the parent a root commit is diffed against.
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
#: The exit codes the installed git hook shim reads (the compiled `git-<event>.sh`; gate.py `script_verdict`):
#: 0 allows, 4 warns (the hook exits 0), 3 asks (refused unless a person's CHOCK_ALLOW names the policy), any other refuses.
SHIM_VERDICT = {0: "allow", 4: "warn", 3: "ask"}
#: Replayed as a person's commit: the agent markers and every waiver are removed from the child's environment.
STRIPPED_ENV = ("CHOCK_AGENT_COMMIT", "CLAUDECODE", "AI_AGENT")
#: Manifest `hook.script.on` names, by the event script they run; `commit` is the pre-commit script.
SCRIPT_EVENT = {"commit-msg": "commit-msg", "pre-commit": "pre-commit", "commit": "pre-commit"}
SCRIPT_TIMEOUT = 120


def script_spec(folder: Path, manifest: dict) -> dict | None:
    """The replay of a pack's `hook.script` at commit, `{"reason": ...}` when it cannot be replayed, else None."""
    on = ((manifest.get("hook") or {}).get("script") or {}).get("on") or []
    events = sorted({SCRIPT_EVENT[e] for e in on if e in SCRIPT_EVENT})
    if not events:
        return {"reason": "pre-push scripts are not replayed"} if on else None
    if len(events) > 1:
        return {"reason": f"the pack runs a script at {' and '.join(events)}; one replay per record"}
    found = sorted(
        p for p in (folder / "implementations").glob(f"{folder.name}-{events[0]}.*") if p.suffix in (".py", ".sh")
    )
    if not found:
        return {"reason": f"no implementations/{folder.name}-{events[0]}.py or .sh"}
    return {"replay": events[0], "script": found[0], "action": "block", "paths": ()}


class NotReplayableError(ValueError):
    """The corpus cannot be replayed faithfully, so nothing is reported for it."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"pre-commit not replayable: cannot clone the corpus ({reason})")


def child_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """The environment a replayed script runs in: no agent marker, no waiver, no GIT_* pointing at another repo."""
    kept = {
        k: v
        for k, v in os.environ.items()
        if k not in STRIPPED_ENV and not k.startswith(("CHOCK_ALLOW", "GIT_")) and k != "PYTHONDONTWRITEBYTECODE"
    }
    return {**kept, "PYTHONDONTWRITEBYTECODE": "1", **(extra or {})}


def run_script(script: Path, cwd: Path, argv: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    """The script as the hook shim runs it: `.py` by this interpreter, `.sh` by bash, from the repo root."""
    cmd = [sys.executable if script.suffix == ".py" else "bash", str(script), *argv]
    try:
        return subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=SCRIPT_TIMEOUT,
            check=False,
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, -1, "", f"timed out after {SCRIPT_TIMEOUT}s")


class Sandbox:
    """A throwaway clone with its own index file, where a commit's tree is the index and its parent is HEAD."""

    def __init__(self, root: Path, base: Path) -> None:
        self.work = base / "work"
        self.env = child_env({"GIT_INDEX_FILE": str(base / "index")})
        try:
            subprocess.run(
                ["git", "clone", "-q", "--no-checkout", "--shared", str(root), str(self.work)],
                capture_output=True, text=True, check=True, env=child_env(),
            )  # fmt: skip
        except subprocess.CalledProcessError as failed:
            raise NotReplayableError(failed.stderr.strip()) from failed

    def _git(self, *args: str) -> None:
        subprocess.run(["git", *args], cwd=self.work, env=self.env, capture_output=True, text=True, check=True)

    def stage(self, sha: str, parent: str) -> None:
        """Index and worktree at `sha`'s tree, HEAD at its parent (unborn for a root commit)."""
        if parent == EMPTY_TREE:
            self._git("symbolic-ref", "HEAD", "refs/heads/replay-unborn")
        else:
            self._git("update-ref", "--no-deref", "HEAD", parent)
        self._git("read-tree", "--reset", "-u", sha)


def measure_script(
    root: Path,
    spec: dict,
    history: list[tuple[str, str, str]],
    engine: ModuleType,
    describe: Callable[[object], list[dict]],
) -> dict:
    """Every commit run through the pack's event script; a commit that is not allowed is a fire."""
    event, script = spec["replay"], spec["script"]
    judged = errors = 0
    fires = []
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        sandbox = Sandbox(root, base) if event == "pre-commit" else None
        for sha, parent, subject in history:
            judged += 1
            if sandbox:
                sandbox.stage(sha, parent)
                proc = run_script(script, sandbox.work, [], sandbox.env)
            else:
                msg = base / "COMMIT_EDITMSG"
                msg.write_text(
                    subprocess.run(
                        ["git", "log", "-1", "--format=%B", sha], cwd=root, capture_output=True, text=True, check=True
                    ).stdout,
                    encoding="utf-8",
                )
                proc = run_script(script, root, [str(msg)], child_env())
            verdict = SHIM_VERDICT.get(proc.returncode, "block")
            if verdict == "allow":
                continue
            result = engine._exit_verdict(script, proc)
            if engine._UNDECIDED in result.message:
                errors += 1
            fires.append({"commit": sha, "subject": subject, "verdict": verdict, "items": describe(result)})
    return {"status": "measured", "judged": judged, "fires": len(fires), "errors": errors, "details": fires}

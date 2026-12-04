# Keep an Agent Inside Its Task

`task-scope` · hook · enforces

<!-- generated:start — tools/gen_policy_docs.py; edit policy-prose.yaml, not this -->

| | |
| :--- | :--- |
| **Type** | `rule` |
| **On Claude Code** | blocks — refuses a matched shell command before it runs. Blocks on an agent's file writes and at turn end. Where its description says it asks, it asks at the write and refuses at turn end, because this client cannot prompt there. If the hook errors, the action goes through (measured) |
| **Manifest tier** | `enforcement: advise` (propagation and index ranking; not what it blocks) |
| **Mechanism** | script gate |
| **Reaches** | `enforced-at-commit` — the command exits non-zero and the commit does not happen |
| **Compiles to** | `git-hook`, `ci-gate`, `ambient-rule` |
| **Eval cases** | 18 total, 16 executable |
| **Enabled by default** | yes |

<!-- generated:end -->

## What it is about

Keeps an agent inside the task. A person commits .chock/task-scope, one glob per line, read from HEAD only; no file means no task and everything is allowed. A shell guard (best effort) and an Edit/Write gate refuse a write, delete, rename or symlink outside the globs; the policy refuses every turn's end, whatever the shell did, but the engine's re-entry cap (REENTRY_CAP = 3, _chock_runtime.py:2007, 2215-2224) turns that into a warning after 3 refused stops in a row or when its stop record cannot be written; at commit it asks. Always writable: .followups.md. Globs: * and ? stay in one segment, ** spans segments, a trailing / is the folder and all under it, case-sensitive; an absolute path outside the repo is not judged. Misses: writes a script makes, a hard link, a file changed and reverted within one turn, a changed binary file at the turn's end, CI (event scripts do not run there).

## What it solves

An agent asked to fix one thing keeps going and edits the files next to it, and a reviewer then has to separate the task from the drift. A person commits `.chock/task-scope` (one glob per line, read from HEAD only) when a task starts; the gate refuses a write, delete, rename or symlink outside it, refuses the turn's end while the working tree holds such a change, and asks at commit. The agent reverts the change, records it as one line in `.followups.md`, or asks the person to widen the scope.

## How it works

A declarative `script` gate, evaluated on `commit` and `tool_use`, action `block`.

Parameters, from `manifest.yaml`:

- `script`

On a match it prints:

> task-scope: this change is outside the task's scope (the reason is above). Revert it, or record it as one line in .followups.md, or ask the person to widen the scope in .chock/task-scope.

## Which primitive it becomes

A **git hook**. `recompile` writes `.chock/compiled/task-scope/git-hook/gate.json`, and `install-hooks` registers a dispatcher entry under `.git/hooks/pre-commit.d/`. The gate is declarative: the compiled JSON is the whole check, so reviewing it reviews the effect rather than the intent.

## Installing it

```bash
chock add task-scope
chock sync .
```

Or [Open in the chock.sh builder](https://chock.sh/coding/builder/#s=eyJzY2hlbWEiOjIsImNsaWVudCI6ImNsYXVkZS1jb2RlIiwiYnVuZGxlIjp7InZlcnNpb24iOiIxLjAuMCJ9LCJjYXRhbG9nIjp7InNvdXJjZSI6Imh0dHBzOi8vZ2l0aHViLmNvbS9vcGVuLWNvZGVyLWFpL2Nob2NrLWNhdGFsb2ciLCJyZWYiOiI1NWY0ZWM1NDYyZjNkMzljZDZiNjA2ZTZhMjM2YjE1MTZmZjNlMzM0In0sInBvbGljaWVzIjpbeyJmcm9tIjoiY2F0YWxvZyIsImlkIjoidGFzay1zY29wZSIsInZlcnNpb24iOiIwLjEuMCIsInNoYTI1NiI6IjZjMjgxZjdkMmE0N2EwMTkwNzVlMDRlYmMxYWJjZWUxMmU4ZDI4YWRiZWE1MTdmNzU3NjIxY2E1NzZhNjRmOTEifV19): this policy preselected for Claude Code, one merged plugin, installed with `chock install --selection <code> --apply`.

Or copy the folder — it does the same thing, byte for byte:

```bash
cp -r base/task-scope  <your-repo>/.agents/policies/task-scope
cd <your-repo> && chock sync --repo .
```

## Customising it

The scope is the committed file `.chock/task-scope`; a person writes it and removes it when the task ends, and an agent cannot change it. The glob language is `*` and `?` within one path segment, `**` across segments, a trailing `/` for a folder and all under it, case-sensitive. A person commits an out-of-scope file with `CHOCK_ALLOW=task-scope` for that one commit; an agent's commit is refused. The engine stops refusing a turn's end after 3 refused stops in a row, and warns instead.

Once copied, the policy is **yours**. `recompile` reads your copy as the source, so an edit reaches the compiled artifact and changes what actually happens. Nothing upstream overwrites it; re-copying from this repo is an explicit act.

After any edit:

```bash
chock sync --repo .   # rebuild the compiled artifact
chock check           # check it still conforms
chock check --only evals task-scope
```

---

[Adoption transcript](adoption.md) — the output of installing exactly this policy into an empty repository, re-derived in CI so it cannot go stale.

Source: [`base/task-scope/`](../../base/task-scope/) · [all policies](../README.md)

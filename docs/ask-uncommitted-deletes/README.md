# Ask Before Deleting Uncommitted Files

`ask-uncommitted-deletes` · rule · enforces

<!-- generated:start — tools/gen_policy_docs.py; edit policy-prose.yaml, not this -->

| | |
| :--- | :--- |
| **Type** | `rule` |
| **On Claude Code** | blocks — refuses a matched shell command before it runs. If the hook errors, the action goes through (measured) |
| **Manifest tier** | `enforcement: advise` (propagation and index ranking; not what it blocks) |
| **Mechanism** | guard script `ask-uncommitted-deletes.py` |
| **Reaches** | `best-effort` on Claude Code, `enforceable` on Cursor, once `chock sync` has run — the tool call is refused before it runs, on a hook that is actually wired up. Claude Code's PreToolUse fails **open**, so a crashed hook silently allows; Cursor's can be told to fail closed, but does not by default |
| **Compiles to** | `pre-tool-use`, `ambient-rule` |
| **Eval cases** | 50 total, 26 executable |
| **Enabled by default** | yes |

<!-- generated:end -->

## What it is about

Best effort, ask only. Asks a person before a shell command deletes or overwrites a file git holds no copy of: an untracked file, or a tracked file with uncommitted changes. Reads rm, git checkout and git restore of a path, git rm -f, and mv or cp onto a file; globs are expanded. Ignored files, clean tracked files and paths outside the repository pass. Misses: scripts, find -delete, redirections.

## What it solves

A file git holds no copy of cannot be undone: an untracked file, or a tracked file with edits not yet
committed. An agent that runs `rm`, `git checkout -- path`, `git restore path`, `git rm -f`, or `mv`/`cp` onto
such a file destroys work no `git reset` brings back. Cleaning up is routine in correct work, so this guard never
refuses: it reads the repository at the moment of the command and asks the person, naming each file and
whether it is untracked or has uncommitted changes. Ignored files (build output, caches) and files git has
pass. `rm -rf` off the safe list and the whole-tree git forms stay with block-destructive-commands.

## How it works

A guard script, `implementations/ask-uncommitted-deletes.py`, run before the agent executes a Bash command. It inspects the proposed command and exits non-zero to refuse it.

The rule text ships alongside, so an agent reading its context knows the constraint before it proposes the command rather than only after being refused:

```text
ask_person: destroys(untracked|modified_tracked) via rm|git(checkout|restore path)|git rm -f|mv|cp onto; name(file, why); say(commit|stash|ask first)
pass: git_has_copy(clean_tracked)|ignored|outside_repo|restore --staged|clean -n|clean -X|rm -rf of safe dirs (block-destructive-commands owns); unreadable_target: ask only if repo has untracked|modified
```

## Which primitive it becomes

A **PreToolUse guard**. `recompile` writes `.chock/compiled/ask-uncommitted-deletes/pre-tool-use/pretooluse.json`, and `install-hooks` merges it into `.claude/settings.json` so the agent consults the guard script before running a Bash command. Until that install runs, the fragment is compiled and enforces nothing, and coverage says so.

## Installing it

```bash
chock add ask-uncommitted-deletes
chock sync .
```

Or [Open in the chock.sh builder](https://chock.sh/coding/builder/#s=eyJzY2hlbWEiOjIsImNsaWVudCI6ImNsYXVkZS1jb2RlIiwiYnVuZGxlIjp7InZlcnNpb24iOiIxLjAuMCJ9LCJjYXRhbG9nIjp7InNvdXJjZSI6Imh0dHBzOi8vZ2l0aHViLmNvbS9vcGVuLWNvZGVyLWFpL2Nob2NrLWNhdGFsb2ciLCJyZWYiOiIwNzBkN2FhY2ViY2NkMTAwNDU1ZDVlYTEwN2MzNzNmNzZmOGY4OTYzIn0sInBvbGljaWVzIjpbeyJmcm9tIjoiY2F0YWxvZyIsImlkIjoiYXNrLXVuY29tbWl0dGVkLWRlbGV0ZXMiLCJ2ZXJzaW9uIjoiMC4xLjAiLCJzaGEyNTYiOiI2YzhlMmQyMDI2YjQ1M2QxZTRlNWM5MmVhOGM2MTllOWNmNzkxYWZiYjlkNDVkY2U2NjdiNTIzNDQ5NmQ5NjI2In1dfQ): this policy preselected for Claude Code, one merged plugin, installed with `chock install --selection <code> --apply`.

Or copy the folder — it does the same thing, byte for byte:

```bash
cp -r base/ask-uncommitted-deletes  <your-repo>/.agents/policies/ask-uncommitted-deletes
cd <your-repo> && chock sync --repo .
```

## Customising it

Nothing is configured: the verdict comes from `git status`. Commit or stash the files first and the same
command passes. The guard cannot tell who made a change, so it also asks about a scratch file the agent made
itself and a change the agent now reverts (`git restore`); that is the safe default. A target the line does
not show (a variable, a substitution, a list piped to xargs) asks only when the repository holds at least one
untracked or modified file.

Once copied, the policy is **yours**. `recompile` reads your copy as the source, so an edit reaches the compiled artifact and changes what actually happens. Nothing upstream overwrites it; re-copying from this repo is an explicit act.

After any edit:

```bash
chock sync --repo .   # rebuild the compiled artifact
chock check           # check it still conforms
chock check --only evals ask-uncommitted-deletes
```

---

[Adoption transcript](adoption.md) — the output of installing exactly this policy into an empty repository, re-derived in CI so it cannot go stale.

Source: [`base/ask-uncommitted-deletes/`](../../base/ask-uncommitted-deletes/) · [all policies](../README.md)

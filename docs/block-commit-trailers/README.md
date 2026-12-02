# Block Banned Commit Trailers

`block-commit-trailers` · rule · enforces

<!-- generated:start — tools/gen_policy_docs.py; edit policy-prose.yaml, not this -->

| | |
| :--- | :--- |
| **Type** | `rule` |
| **On Claude Code** | advisory — text only in a plugin. Nothing in the plugin stops a violation. The plugin does not carry the enforcement the manifest declares |
| **Manifest tier** | `enforcement: advise` (propagation and index ranking; not what it blocks) |
| **Mechanism** | commit-time guard script `block-commit-trailers-commit-msg.py` |
| **Reaches** | `enforced-at-commit` — the script exits non-zero and the commit does not happen |
| **Compiles to** | `git-hook`, `ambient-rule` |
| **Eval cases** | 12 total, 10 executable |
| **Enabled by default** | yes |

<!-- generated:end -->

## What it is about

A repo lists the commit trailers it will not accept in .chock/commit-trailers.json (Co-Authored-By naming an agent, Generated-by). A commit-msg hook reads the final trailer block as git interpret-trailers does and asks on a banned key, case-insensitive, with an optional value regex. No list allows all. A person answers with CHOCK_ALLOW; an agent's commit is refused. Misses: CI does not run this check, and a message that never passes through git commit is not read.

## What it solves

An agent adds its own attribution to a commit as a trailer (Co-Authored-By naming a model, Generated-by), and a repo that does not accept it finds the line in history only after it is pushed. A commit-msg hook reads the message before the commit exists.

## How it works

A guard script, `implementations/block-commit-trailers-commit-msg.py`, run by the git hook at every commit with no arguments. It reads the staged revision of each file from git and exits non-zero to refuse the commit.

The rule text ships alongside, so an agent reading its context knows the constraint before it stages the change rather than only after being refused:

```text
commit_message: ask if final_trailer_block(git interpret-trailers --parse) has key banned in .chock/commit-trailers.json {"banned":[{"key":K,"value_regex":R?}]}; key: case_insensitive; body_line != trailer; no_file|empty: allow
on(asked): remove(trailer); answer: CHOCK_ALLOW=block-commit-trailers by a person; agent: never(set|edit .chock/), ask(person)
```

## Which primitive it becomes

A **commit-time guard script**. `recompile` registers `implementations/block-commit-trailers-commit-msg.py` under `.git/hooks/pre-commit.d/`, and the hook runs it at every commit (a commit-msg script gets git's message file as its one argument, any other none). The script reads the change from git itself and exits non-zero to refuse; the rule text compiles to `ambient-rule` beside it, so the agent knows the constraint before the commit is refused.

## Installing it

```bash
chock add block-commit-trailers
chock sync .
```

Or [Open in the chock.sh builder](https://chock.sh/coding/builder/#s=eyJzY2hlbWEiOjIsImNsaWVudCI6ImNsYXVkZS1jb2RlIiwiYnVuZGxlIjp7InZlcnNpb24iOiIxLjAuMCJ9LCJjYXRhbG9nIjp7InNvdXJjZSI6Imh0dHBzOi8vZ2l0aHViLmNvbS9vcGVuLWNvZGVyLWFpL2Nob2NrLWNhdGFsb2ciLCJyZWYiOiIyMGY1ODNmOWI4NjNlNWI2ODU2OGQ1ODUyZjUzODI4N2E1Zjc3MWE3In0sInBvbGljaWVzIjpbeyJmcm9tIjoiY2F0YWxvZyIsImlkIjoiYmxvY2stY29tbWl0LXRyYWlsZXJzIiwidmVyc2lvbiI6IjAuMS4wIiwic2hhMjU2IjoiMTk5NDhiNzFjMWNhMTFhMWYyNTE1ZGFjNzE3OWNiNmEyNmQ3N2U4N2E2Y2YwNjRmOGU1NDhjYjMxYTZlMDJlZCJ9XX0): this policy preselected for Claude Code, one merged plugin, installed with `chock install --selection <code> --apply`.

Or copy the folder — it does the same thing, byte for byte:

```bash
cp -r base/block-commit-trailers  <your-repo>/.agents/policies/block-commit-trailers
cd <your-repo> && chock sync --repo .
```

## Customising it

The whole policy is the banned list in the repo's commit-trailers file under the chock folder. Add a key to ban it; leave value_regex out to ban every value. No file, or an empty list, allows everything. That folder is a protected path, so an agent cannot edit the list away. A body line that looks like a trailer is not read; only the final trailer block is. CI does not run this check.

Once copied, the policy is **yours**. `recompile` reads your copy as the source, so an edit reaches the compiled artifact and changes what actually happens. Nothing upstream overwrites it; re-copying from this repo is an explicit act.

After any edit:

```bash
chock sync --repo .   # rebuild the compiled artifact
chock check           # check it still conforms
chock check --only evals block-commit-trailers
```

---

[Adoption transcript](adoption.md) — the output of installing exactly this policy into an empty repository, re-derived in CI so it cannot go stale.

Source: [`base/block-commit-trailers/`](../../base/block-commit-trailers/) · [all policies](../README.md)

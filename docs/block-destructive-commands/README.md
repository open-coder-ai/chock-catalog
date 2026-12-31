# Block Destructive Commands

`block-destructive-commands` · rule · enforces

<!-- generated:start — tools/gen_policy_docs.py; edit policy-prose.yaml, not this -->

| | |
| :--- | :--- |
| **Type** | `rule` |
| **On Claude Code** | blocks — refuses a matched shell command before it runs. Where its description says it asks, it asks. If the hook errors, the action goes through (measured) |
| **Manifest tier** | `enforcement: advise` (propagation and index ranking; not what it blocks) |
| **Mechanism** | commit-time guard script `block-destructive-commands-pre-push.py` |
| **Reaches** | `enforced-at-commit` — the script exits non-zero and the commit does not happen |
| **Compiles to** | `git-hook`, `ambient-rule` |
| **Eval cases** | 201 total, 201 executable |
| **Enabled by default** | yes |

<!-- generated:end -->

## What it is about

Best-effort, on parsed commands. Its table is shared with rtk-dangerous-actions-blocker. Blocks rm -r of root, home, abs paths, .git (not /tmp/name or cache finds), chmod -R of system dirs, dd, mkfs, format, lockouts, force/delete/mirror push, history rewrites, checkout -f, switch --discard, IaC/cloud/DB drops. Asks: unlisted rm -rf, DB/stack wipes, truncate/shred/rsync/Remove-Item on uncommitted files, kubectl delete one, stash drop, auto-approve, drain, prunes, API deletes. Dry runs pass. Pre-push: ff only.

## What it solves

The command that cannot be undone: `rm -rf` against an absolute or home path, a force push over someone else's work, `git reset --hard` across uncommitted changes, `terraform destroy`. The cost is not the mistake, it is that there is nothing to recover from.

## How it works

A guard script, `implementations/block-destructive-commands-pre-push.py`, run by the git hook at every commit with no arguments. It reads the staged revision of each file from git and exits non-zero to refuse the commit.

The rule text ships alongside, so an agent reading its context knows the constraint before it stages the change rather than only after being refused:

```text
block: rm|mv|chmod|chown_-R(root|home|sys),rm_-rf(abs|.|.git),dd|mkfs|format|wipefs|shred,lockout,git(push_-f|+ref|-d|--mirror,reset_--hard,clean_-f,checkout_-f|.,restore_.,switch_--discard,history),iac_destroy,cloud|k8s|helm_delete,sql_drop
ask: rm_-rf(unlisted),db|stack_wipe,truncate|shred|rsync|Remove-Item(uncommitted),kubectl_delete(1),lease_bare,stash_drop,branch_-D,auto-approve,drain,prune,api_DELETE;pass: dry_run,/tmp/name,cache_find;push: ff_only
```

## Which primitive it becomes

A **commit-time guard script**. `recompile` registers `implementations/block-destructive-commands-pre-push.py` under `.git/hooks/pre-commit.d/`, and the hook runs it at every commit (a commit-msg script gets git's message file as its one argument, any other none). The script reads the change from git itself and exits non-zero to refuse; the rule text compiles to `ambient-rule` beside it, so the agent knows the constraint before the commit is refused.

## Installing it

```bash
chock add block-destructive-commands
chock sync .
```

Or [Open in the chock.sh builder](https://chock.sh/coding/builder/#s=eyJzY2hlbWEiOjIsImNsaWVudCI6ImNsYXVkZS1jb2RlIiwiYnVuZGxlIjp7InZlcnNpb24iOiIxLjAuMCJ9LCJjYXRhbG9nIjp7InNvdXJjZSI6Imh0dHBzOi8vZ2l0aHViLmNvbS9vcGVuLWNvZGVyLWFpL2Nob2NrLWNhdGFsb2ciLCJyZWYiOiJmZTIxZWIwYWI0MmRmMmE0YWQ0Nzg5ZWY0Y2MyMmRjZDM2YmFmZDE1In0sInBvbGljaWVzIjpbeyJmcm9tIjoiY2F0YWxvZyIsImlkIjoiYmxvY2stZGVzdHJ1Y3RpdmUtY29tbWFuZHMiLCJ2ZXJzaW9uIjoiMC40LjEiLCJzaGEyNTYiOiJlNGYzMTJiZGE4MWE2NTU5MmNiODFhMTUzZTIxMzljN2JlZmZiYmVhNDNjOTczZjFmYjFkZjJlOWUyM2IzZDJmIn1dfQ): this policy preselected for Claude Code, one merged plugin, installed with `chock install --selection <code> --apply`.

Or copy the folder — it does the same thing, byte for byte:

```bash
cp -r base/block-destructive-commands  <your-repo>/.agents/policies/block-destructive-commands
cd <your-repo> && chock sync --repo .
```

## Customising it

The command list in the guard script is the whole policy; add the destructive commands your stack actually has (`helm uninstall`, `aws s3 rm --recursive`, `dropdb`). Read the manifest description first: it names the bypass classes this cannot see, and adding entries does not narrow them.

Once copied, the policy is **yours**. `recompile` reads your copy as the source, so an edit reaches the compiled artifact and changes what actually happens. Nothing upstream overwrites it; re-copying from this repo is an explicit act.

After any edit:

```bash
chock sync --repo .   # rebuild the compiled artifact
chock check           # check it still conforms
chock check --only evals block-destructive-commands
```

---

[Adoption transcript](adoption.md) — the output of installing exactly this policy into an empty repository, re-derived in CI so it cannot go stale.

Source: [`base/block-destructive-commands/`](../../base/block-destructive-commands/) · [all policies](../README.md)

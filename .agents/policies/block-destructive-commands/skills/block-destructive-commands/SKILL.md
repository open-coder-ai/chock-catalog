---
name: block-destructive-commands
description: "Best-effort, on parsed commands. Its table is shared with rtk-dangerous-actions-blocker. Blocks rm -r of root, home, abs paths, .git (not /tmp/name or cache finds), chmod -R of system dirs, dd, mkfs, format, lockouts, force/delete/mirror push, history rewrites, checkout -f, switch --discard, IaC/cloud/DB drops. Asks: unlisted rm -rf, DB/stack wipes, truncate/shred/rsync/Remove-Item on uncommitted files, kubectl delete one, stash drop, auto-approve, drain, prunes, API deletes. Dry runs pass. Pre-push: ff only."
metadata:
  chock.artifact: rule
  chock.enforcement: advise
  chock.coverage_without_chock: advisory
---

# Block Destructive Commands

Best-effort, on parsed commands. Its table is shared with rtk-dangerous-actions-blocker. Blocks rm -r of root, home, abs paths, .git (not /tmp/name or cache finds), chmod -R of system dirs, dd, mkfs, format, lockouts, force/delete/mirror push, history rewrites, checkout -f, switch --discard, IaC/cloud/DB drops. Asks: unlisted rm -rf, DB/stack wipes, truncate/shred/rsync/Remove-Item on uncommitted files, kubectl delete one, stash drop, auto-approve, drain, prunes, API deletes. Dry runs pass. Pre-push: ff only.

```
block: rm|mv|chmod|chown_-R(root|home|sys),rm_-rf(abs|.|.git),dd|mkfs|format|wipefs|shred,lockout,git(push_-f|+ref|-d|--mirror,reset_--hard,clean_-f,checkout_-f|.,restore_.,switch_--discard,history),iac_destroy,cloud|k8s|helm_delete,sql_drop
ask: rm_-rf(unlisted),db|stack_wipe,truncate|shred|rsync|Remove-Item(uncommitted),kubectl_delete(1),lease_bare,stash_drop,branch_-D,auto-approve,drain,prune,api_DELETE;pass: dry_run,/tmp/name,cache_find;push: ff_only
```

This skill is advisory: the client reading it has no mechanism to enforce it. The same policy compiled by `chock` can refuse an agent's shell command before it runs and a change at push. See https://github.com/open-coder-ai/chock

<!-- chock:hooks:start (compiled by chock -- edit .agents/policies/block-destructive-commands/) -->
```
block: rm|mv|chmod|chown_-R(root|home|sys),rm_-rf(abs|.|.git),dd|mkfs|format|wipefs|shred,lockout,git(push_-f|+ref|-d|--mirror,reset_--hard,clean_-f,checkout_-f|.,restore_.,switch_--discard,history),iac_destroy,cloud|k8s|helm_delete,sql_drop
ask: rm_-rf(unlisted),db|stack_wipe,truncate|shred|rsync|Remove-Item(uncommitted),kubectl_delete(1),lease_bare,stash_drop,branch_-D,auto-approve,drain,prune,api_DELETE;pass: dry_run,/tmp/name,cache_find;push: ff_only
```
<!-- chock:hooks:end -->

---
name: block-secret-store-reads
description: "Best-effort guard against an agent reading credentials from the shell: cat, cp, Copy-Item or tar on ~/.ssh, ~/.aws, agent CLI dirs, browser DBs, wallets, .env, key files. Also token and secret-manager printers (gh, aws, gcloud, az, vault) and cloud metadata credential paths. Asks on env dumps, compose config, terraform output, heroku config. Misses: scripts, unresolved variables, xargs lists, $(...) results, pipeline copies, other secret tools, metadata reached by DNS name, proxy or SDK."
metadata:
  chock.artifact: rule
  chock.enforcement: advise
  chock.coverage_without_chock: advisory
---

# Block Reading Stored Credentials

Best-effort guard against an agent reading credentials from the shell: cat, cp, Copy-Item or tar on ~/.ssh, ~/.aws, agent CLI dirs, browser DBs, wallets, .env, key files. Also token and secret-manager printers (gh, aws, gcloud, az, vault) and cloud metadata credential paths. Asks on env dumps, compose config, terraform output, heroku config. Misses: scripts, unresolved variables, xargs lists, $(...) results, pipeline copies, other secret tools, metadata reached by DNS name, proxy or SDK.

```
never(read|print): stores(~/.ssh(not_*.pub)|~/.aws|~/.npmrc|~/.netrc|~/.kube|~/.gnupg|agent_cli_dirs|browser_dbs|wallets|.env(not_.env.example)|.dev.vars|master.key|*.tfstate)|tokens(gh_auth|aws_sts|git_credential)|secret_manager_values|metadata_creds(169.254.*|fd00:ec2::254|metadata.google.internal), via(reader|copy|archive|<|interpreter|curl)
ask: env|printenv|set|export_-p|Env:|compose_config|tf_output|heroku_config  # if(value_needed): ask_person_for_that_value
```

This skill is advisory: the client reading it has no mechanism to enforce it. The same policy compiled by `chock` can refuse an agent's shell command before it runs. See https://github.com/open-coder-ai/chock

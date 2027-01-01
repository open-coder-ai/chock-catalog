# Block Reading Stored Credentials

`block-secret-store-reads` · rule · enforces

<!-- generated:start — tools/gen_policy_docs.py; edit policy-prose.yaml, not this -->

| | |
| :--- | :--- |
| **Type** | `rule` |
| **On Claude Code** | blocks — refuses a matched shell command before it runs. Where its description says it asks, it asks. If the hook errors, the action goes through (measured) |
| **Manifest tier** | `enforcement: advise` (propagation and index ranking; not what it blocks) |
| **Mechanism** | guard script `block-secret-store-reads.py` |
| **Reaches** | `best-effort` on Claude Code, `enforceable` on Cursor, once `chock sync` has run — the tool call is refused before it runs, on a hook that is actually wired up. Claude Code's PreToolUse fails **open**, so a crashed hook silently allows; Cursor's can be told to fail closed, but does not by default |
| **Compiles to** | `pre-tool-use`, `ambient-rule` |
| **Eval cases** | 135 total, 135 executable |
| **Enabled by default** | yes |

<!-- generated:end -->

## What it is about

Best-effort guard against an agent reading credentials from the shell: cat, cp, Copy-Item or tar on ~/.ssh, ~/.aws, agent CLI dirs, browser DBs, wallets, .env, key files. Also token and secret-manager printers (gh, aws, gcloud, az, vault) and cloud metadata credential paths. Asks on env dumps, compose config, terraform output, heroku config. Misses: scripts, unresolved variables, xargs lists, $(...) results, pipeline copies, other secret tools, metadata reached by DNS name, proxy or SDK.

## What it solves

A prompt-injected or careless agent can read a developer's credentials with one ordinary command: `cat ~/.npmrc`,
`base64 ~/.aws/credentials`, `tar czf x.tgz ~/.ssh`, `gh auth token`. Once the value is in the transcript it
can be sent anywhere, and the supply-chain worms of 2025 (s1ngularity, Shai-Hulud) did exactly this with the
victim's own agent CLI. This guard refuses the read before it runs and tells the agent to ask the person for
the one value it needs. Template files, listings and public keys stay readable.

## How it works

A guard script, `implementations/block-secret-store-reads.py`, run before the agent executes a Bash command. It inspects the proposed command and exits non-zero to refuse it.

The rule text ships alongside, so an agent reading its context knows the constraint before it proposes the command rather than only after being refused:

```text
never(read|print): stores(~/.ssh(not_*.pub)|~/.aws|~/.npmrc|~/.netrc|~/.kube|~/.gnupg|agent_cli_dirs|browser_dbs|wallets|.env(not_.env.example)|.dev.vars|master.key|*.tfstate)|tokens(gh_auth|aws_sts|git_credential)|secret_manager_values|metadata_creds(169.254.*|fd00:ec2::254|metadata.google.internal), via(reader|copy|archive|<|interpreter|curl)
ask: env|printenv|set|export_-p|Env:|compose_config|tf_output|heroku_config  # if(value_needed): ask_person_for_that_value
```

## Which primitive it becomes

A **PreToolUse guard**. `recompile` writes `.chock/compiled/block-secret-store-reads/pre-tool-use/pretooluse.json`, and `install-hooks` merges it into `.claude/settings.json` so the agent consults the guard script before running a Bash command. Until that install runs, the fragment is compiled and enforces nothing, and coverage says so.

## Installing it

```bash
chock add block-secret-store-reads
chock sync .
```

Or [Open in the chock.sh builder](https://chock.sh/coding/builder/#s=eyJzY2hlbWEiOjIsImNsaWVudCI6ImNsYXVkZS1jb2RlIiwiYnVuZGxlIjp7InZlcnNpb24iOiIxLjAuMCJ9LCJjYXRhbG9nIjp7InNvdXJjZSI6Imh0dHBzOi8vZ2l0aHViLmNvbS9vcGVuLWNvZGVyLWFpL2Nob2NrLWNhdGFsb2ciLCJyZWYiOiJmZTIxZWIwYWI0MmRmMmE0YWQ0Nzg5ZWY0Y2MyMmRjZDM2YmFmZDE1In0sInBvbGljaWVzIjpbeyJmcm9tIjoiY2F0YWxvZyIsImlkIjoiYmxvY2stc2VjcmV0LXN0b3JlLXJlYWRzIiwidmVyc2lvbiI6IjAuMC4xMCIsInNoYTI1NiI6ImI0YmQyZTE5OWM3YzBkMzVmZGEyNjZkM2RiZTVjZjNjNzA3MjZjNmE5Mzc5YjY4YzE4MTcwMGU5ODMxZWQ3MmUifV19): this policy preselected for Claude Code, one merged plugin, installed with `chock install --selection <code> --apply`.

Or copy the folder — it does the same thing, byte for byte:

```bash
cp -r base/block-secret-store-reads  <your-repo>/.agents/policies/block-secret-store-reads
cd <your-repo> && chock sync --repo .
```

## Customising it

The stores, readers and token printers are one data file, `implementations/data/secret_stores.json`
(365-day freshness, checked in CI); add a path or a reader there and an eval case beside it. A store that is a
directory needs no per-file rows. `relative` says whether a bare relative name may match (`always`, `code` for
interpreter text only, `never`). Nothing waives a refusal in-band: the person runs the command themselves.

Once copied, the policy is **yours**. `recompile` reads your copy as the source, so an edit reaches the compiled artifact and changes what actually happens. Nothing upstream overwrites it; re-copying from this repo is an explicit act.

After any edit:

```bash
chock sync --repo .   # rebuild the compiled artifact
chock check           # check it still conforms
chock check --only evals block-secret-store-reads
```

---

[Adoption transcript](adoption.md) — the output of installing exactly this policy into an empty repository, re-derived in CI so it cannot go stale.

Source: [`base/block-secret-store-reads/`](../../base/block-secret-store-reads/) · [all policies](../README.md)

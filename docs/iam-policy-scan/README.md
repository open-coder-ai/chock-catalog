# IAM Policy Scan

`iam-policy-scan` · hook · enforces

<!-- generated:start — tools/gen_policy_docs.py; edit policy-prose.yaml, not this -->

| | |
| :--- | :--- |
| **Type** | `hook` |
| **On Claude Code** | blocks — blocks on an agent's file writes and at turn end. Where its description says it asks, it asks at the write and refuses at turn end, because this client cannot prompt there. If the hook errors, the action goes through (measured) |
| **Manifest tier** | `enforcement: block` (propagation and index ranking; not what it blocks) |
| **Mechanism** | script gate |
| **Reaches** | `enforced-at-commit` — the command exits non-zero and the commit does not happen |
| **Compiles to** | `git-hook`, `ci-gate`, `ambient-rule` |
| **Eval cases** | 69 total, 69 executable |
| **Enabled by default** | yes |

<!-- generated:end -->

## What it is about

Reads IAM, RBAC and role documents whole (JSON, YAML, Terraform, ARM, Bicep, k8s). Refuses Action star, an inverted key, a service wildcard or iam:PassRole on every resource; AdministratorAccess; public trust; cluster-admin; subscription Owner; GCP owner/editor; Azure role Actions star. Asks for writes on every resource, cross-account trust. Only added grants. Misses computed grants, partial wildcards, outside variables, k8s escalate/bind/anonymous, secret reads. Waiver: pragma or sidecar.

## What it solves

The wildcard grant that survives a line-by-line check because it was written over several lines: `"Action": [` then `"*"` on its own line, an Allow with `NotAction`, a statement pretty-printed by a formatter, a `jsonencode` object in Terraform, a YAML alias. The same one-line gate that catches `"Action": "*"` cannot see any of those; this one reads the whole document and judges the statement.

## How it works

A declarative `script` gate, evaluated on `commit` and `tool_use`, action `block`.

Parameters, from `manifest.yaml`:

- `script`

On a match it prints:

> Broad IAM, RBAC or role grant added. Name the actions, resources and principals the task needs: no Action star, no service wildcard or iam:PassRole on every resource, no write actions on every resource, no AdministratorAccess attached, no Allow with NotAction, NotResource or NotPrincipal, no public principal without a Condition, no cluster-admin binding, no GCP roles/owner or roles/editor, no Azure role with Actions star, no Owner or Contributor at subscription scope. A reviewed exception is a person's: a pragma comment 'pragma: allowlist broad-privilege' beside the grant (YAML, Terraform, Bicep), or an entry in .chock/iam-policy-scan.json for strict JSON, which cannot carry a comment. In the agent a waiver counts only once a person has committed it, so an agent asks a person.

## Which primitive it becomes

A **git hook**. `recompile` writes `.chock/compiled/iam-policy-scan/git-hook/gate.json`, and `install-hooks` registers a dispatcher entry under `.git/hooks/pre-commit.d/`. The gate is declarative: the compiled JSON is the whole check, so reviewing it reviews the effect rather than the intent.

## Installing it

```bash
chock add iam-policy-scan
chock sync .
```

Or [Open in the chock.sh builder](https://chock.sh/coding/builder/#s=eyJzY2hlbWEiOjIsImNsaWVudCI6ImNsYXVkZS1jb2RlIiwiYnVuZGxlIjp7InZlcnNpb24iOiIxLjAuMCJ9LCJjYXRhbG9nIjp7InNvdXJjZSI6Imh0dHBzOi8vZ2l0aHViLmNvbS9vcGVuLWNvZGVyLWFpL2Nob2NrLWNhdGFsb2ciLCJyZWYiOiI5YTMxNzg4NTMzOGMyZGZjYWJmN2Y4MDExN2JlN2ZjNjcxZjJiN2Q4In0sInBvbGljaWVzIjpbeyJmcm9tIjoiY2F0YWxvZyIsImlkIjoiaWFtLXBvbGljeS1zY2FuIiwidmVyc2lvbiI6IjAuMS41Iiwic2hhMjU2IjoiMTExYTRiMzc4NzI3N2FiNWEwNWQyOTVhZmI1ZmI0NjkzOTUxMTZlYTMyYjVjNTJkYzBjZjk0ZmUyNDk3M2E0ZCJ9XX0): this policy preselected for Claude Code, one merged plugin, installed with `chock install --selection <code> --apply`.

Or copy the folder — it does the same thing, byte for byte:

```bash
cp -r agentic-security/iam-policy-scan  <your-repo>/.agents/policies/iam-policy-scan
cd <your-repo> && chock sync --repo .
```

## Customising it

New packs run in the `observe` rollout first (`rollout: observe` in `.chock/config.yaml`) until the false-positive rate on your own repository is known. A reviewed exception is a `# pragma: allowlist broad-privilege` comment beside the grant, or, for JSON, which cannot carry a comment, an entry in `.chock/iam-policy-scan.json` naming the path, the rule and the statement id the refusal prints. Computed grants (a reference, a function result) and templated YAML that will not parse are not judged.

Once copied, the policy is **yours**. `recompile` reads your copy as the source, so an edit reaches the compiled artifact and changes what actually happens. Nothing upstream overwrites it; re-copying from this repo is an explicit act.

After any edit:

```bash
chock sync --repo .   # rebuild the compiled artifact
chock check           # check it still conforms
chock check --only evals iam-policy-scan
```

---

[Adoption transcript](adoption.md) — the output of installing exactly this policy into an empty repository, re-derived in CI so it cannot go stale.

Source: [`agentic-security/iam-policy-scan/`](../../agentic-security/iam-policy-scan/) · [all policies](../README.md)

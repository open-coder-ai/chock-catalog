# Scan Secrets

`scan-secrets` · hook · enforces

<!-- generated:start — tools/gen_policy_docs.py; edit policy-prose.yaml, not this -->

| | |
| :--- | :--- |
| **Type** | `hook` |
| **On Claude Code** | asks — asks on an agent's file writes. It refuses at turn end, because this client cannot prompt there. If the hook errors, the action goes through (measured) |
| **Manifest tier** | `enforcement: block` (propagation and index ranking; not what it blocks) |
| **Mechanism** | content_regex gate |
| **Reaches** | `enforced-at-commit` — the command exits non-zero and the commit does not happen |
| **Compiles to** | `git-hook`, `ci-gate`, `ambient-rule` |
| **Eval cases** | 94 total, 94 executable |
| **Enabled by default** | yes |

<!-- generated:end -->

## What it is about

Asks while you work, fails the check on GitHub: vendor tokens, JWTs, private keys, named key/token/secret/password values, URI and Authorization literals, Azure keys, CLI password flags, npm/netrc/docker/kube/WordPress lines; files by name (.env*, .key, key stores, SSH keys, tfstate, browser stores). Allows AWS's example keys, a command password beside a loopback host, sort.key. Misses: passwords under 12 characters outside commands and credential files, XML elements, entropy, checksums, cards, JSON and kubeconfig structure, Stripe test keys, a harmless .env (asked), ALL_CAPS or stock-word credential-file values, fc/xai keys in a path, split or encoded values, unlisted names, spaces in quotes, headerless .pem, references, placeholders, expressions. No ask in the client: denied; a person's commit is refused until they run the command named; turn end warns. Runs: commit, agent write, turn end, CI. Pragma same line; agent: only if in HEAD; MCP gateway: never.

## What it solves

Credentials reaching history, where deleting them does not remove them. Every key that lands has to be rotated, and rotation is the expensive part.

## How it works

A declarative `content_regex` gate, evaluated on `commit` and `tool_use`, action `ask`.

Parameters, from `manifest.yaml`:

- `allowlist_pragma`
- `content_pattern`
- `forbidden_path_regex`
- `scan`

On a match it prints:

> The files listed hold a value shaped like a credential, or are files that usually hold one. It may be made up: if it is not a real secret, say yes; the check on GitHub still fails on it. If it is real, remove it and change (rotate) it. For a stand-in value, write ${SECRET_VALUE}; a file asked about by its name stays asked about. '# pragma: allowlist secret' on the same line marks a documented test fixture; in the agent (tool use, the turn's end) it counts only when that exact line is already committed in HEAD, so an agent asks a person rather than writing the pragma itself.

## Which primitive it becomes

A **git hook**. `recompile` writes `.chock/compiled/scan-secrets/git-hook/gate.json`, and `install-hooks` registers a dispatcher entry under `.git/hooks/pre-commit.d/`. The gate is declarative: the compiled JSON is the whole check, so reviewing it reviews the effect rather than the intent.

## Installing it

```bash
chock add scan-secrets
chock sync .
```

Or [Open in the chock.sh builder](https://chock.sh/coding/builder/#s=eyJzY2hlbWEiOjIsImNsaWVudCI6ImNsYXVkZS1jb2RlIiwiYnVuZGxlIjp7InZlcnNpb24iOiIxLjAuMCJ9LCJjYXRhbG9nIjp7InNvdXJjZSI6Imh0dHBzOi8vZ2l0aHViLmNvbS9vcGVuLWNvZGVyLWFpL2Nob2NrLWNhdGFsb2ciLCJyZWYiOiI5ZjE4YmViOGRmNWRmMjRjOGIxYzFlNDdiMjg5NjQwZWY4YzgzNTk0In0sInBvbGljaWVzIjpbeyJmcm9tIjoiY2F0YWxvZyIsImlkIjoic2Nhbi1zZWNyZXRzIiwidmVyc2lvbiI6IjAuMS44Iiwic2hhMjU2IjoiMGNmYjA4OTNkMjU4N2RhN2NhMjU0ZDA4OWYzZjA0MmU1YTU0MjA2NjRiMTU1MDQzZjQyM2U4Y2QzNjIxMTIxMSJ9XX0): this policy preselected for Claude Code, one merged plugin, installed with `chock install --selection <code> --apply`.

Or copy the folder — it does the same thing, byte for byte:

```bash
cp -r base/scan-secrets  <your-repo>/.agents/policies/scan-secrets
cd <your-repo> && chock sync --repo .
```

## Customising it

`params.content_pattern` is one regex and adding your own token formats is the main thing to do here -- internal key prefixes are exactly what a generic scanner misses. `params.forbidden_path_regex` covers file types; `params.allowlist_pragma` sets the inline escape for documented fixtures.

Once copied, the policy is **yours**. `recompile` reads your copy as the source, so an edit reaches the compiled artifact and changes what actually happens. Nothing upstream overwrites it; re-copying from this repo is an explicit act.

After any edit:

```bash
chock sync --repo .   # rebuild the compiled artifact
chock check           # check it still conforms
chock check --only evals scan-secrets
```

---

[Adoption transcript](adoption.md) — the output of installing exactly this policy into an empty repository, re-derived in CI so it cannot go stale.

Source: [`base/scan-secrets/`](../../base/scan-secrets/) · [all policies](../README.md)

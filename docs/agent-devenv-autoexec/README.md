# Flag Dev Tools That Run Code on Open

`agent-devenv-autoexec` · hook · enforces

<!-- generated:start — tools/gen_policy_docs.py; edit policy-prose.yaml, not this -->

| | |
| :--- | :--- |
| **Type** | `rule` |
| **On Claude Code** | blocks — blocks on an agent's file writes and at turn end. Where its description says it asks, it asks at the write and refuses at turn end, because this client cannot prompt there. If the hook errors, the action goes through (measured) |
| **Manifest tier** | `enforcement: block` (propagation and index ranking; not what it blocks) |
| **Mechanism** | script gate |
| **Reaches** | `enforced-at-commit` — the command exits non-zero and the commit does not happen |
| **Compiles to** | `git-hook`, `ci-gate`, `ambient-rule` |
| **Eval cases** | 64 total, 64 executable |
| **Enabled by default** | yes |

<!-- generated:end -->

## What it is about

Blocks a write that makes a dev tool download and run (incl. unpinned npx/uvx the repo does not declare), run encoded text or another agent folder's script; asks for other self-run commands (hooks, status line, helpers, folder open, MCP servers), and for docker run, npx pkg@1, cargo install and the like. Also blocks auto-approve, trust off, redirecting env, git exec keys; asks for .envrc, husky and over-long input. Additions only. Misses interpreted code, unlisted files (references/limits.md).

## What it solves

Files that make a developer tool run code with nobody pressing run: an agent hook or credential helper, an endpoint override that sends the agent's key elsewhere, a task that runs when the folder opens, a dev container command that runs on the host, a shell-entry or git hook file, a git config key that runs a program. An agent prompt-injected into writing one of these gets code execution on the next open, clone or checkout.

## How it works

A declarative `script` gate, evaluated on `commit` and `tool_use`, action `block`.

Parameters, from `manifest.yaml`:

- `script`

On a match it prints:

> A file that a developer tool runs on its own makes it download and run code, run encoded text, skip an approval or run without anyone asking for it, or such a config cannot be read. Remove it, or ask a person to review it. A reviewed line may carry 'chock: allow <rule-id>' where the file has comments, and a JSON file a top-level "chock:allow" key naming the rule and the command; a person adds either in their own commit. In the agent a waiver counts only when already committed in HEAD, so an agent asks the person rather than writing it.

## Which primitive it becomes

A **git hook**. `recompile` writes `.chock/compiled/agent-devenv-autoexec/git-hook/gate.json`, and `install-hooks` registers a dispatcher entry under `.git/hooks/pre-commit.d/`. The gate is declarative: the compiled JSON is the whole check, so reviewing it reviews the effect rather than the intent.

## Installing it

```bash
chock add agent-devenv-autoexec
chock sync .
```

Or [Open in the chock.sh builder](https://chock.sh/coding/builder/#s=eyJzY2hlbWEiOjIsImNsaWVudCI6ImNsYXVkZS1jb2RlIiwiYnVuZGxlIjp7InZlcnNpb24iOiIxLjAuMCJ9LCJjYXRhbG9nIjp7InNvdXJjZSI6Imh0dHBzOi8vZ2l0aHViLmNvbS9vcGVuLWNvZGVyLWFpL2Nob2NrLWNhdGFsb2ciLCJyZWYiOiJjOTlhMjlmNGU3ZjhhY2QzZDQ5M2M1NTIwY2FhMGNmYmM0YWQ4YzA1In0sInBvbGljaWVzIjpbeyJmcm9tIjoiY2F0YWxvZyIsImlkIjoiYWdlbnQtZGV2ZW52LWF1dG9leGVjIiwidmVyc2lvbiI6IjAuMC40Iiwic2hhMjU2IjoiZWQ4OTA5ZDE4MjQ1MGE5NGU0MjRmOWFmZGYxMThiYjgyNWNiMzI2OWE2NTlhMzc5ZDY3MGUxM2YxMDhkMDBmZiJ9XX0): this policy preselected for Claude Code, one merged plugin, installed with `chock install --selection <code> --apply`.

Or copy the folder — it does the same thing, byte for byte:

```bash
cp -r base/agent-devenv-autoexec  <your-repo>/.agents/policies/agent-devenv-autoexec
cd <your-repo> && chock sync --repo .
```

## Customising it

It ships at action block. It blocks an added command that downloads and runs code, is encoded or runs another agent folder's script, and added auto-approval, trust switched off, redirecting env and git exec keys. It asks a person about other commands a tool runs by itself, `.envrc`, husky and over-long input. A person lets a reviewed line through in their own commit: in a file that has comments, with `chock: allow <rule-id>`; in a JSON file, with a top-level `chock:allow` key naming the rule and the key the message prints, which covers an ask, never a block, and counts once it is in the base. In the agent a waiver counts only when already committed, so the agent asks the person.

Once copied, the policy is **yours**. `recompile` reads your copy as the source, so an edit reaches the compiled artifact and changes what actually happens. Nothing upstream overwrites it; re-copying from this repo is an explicit act.

After any edit:

```bash
chock sync --repo .   # rebuild the compiled artifact
chock check           # check it still conforms
chock check --only evals agent-devenv-autoexec
```

---

[Adoption transcript](adoption.md) — the output of installing exactly this policy into an empty repository, re-derived in CI so it cannot go stale.

Source: [`base/agent-devenv-autoexec/`](../../base/agent-devenv-autoexec/) · [all policies](../README.md)

# Block Pip System Override

`block-pip-system-override` · rule · enforces

<!-- generated:start — tools/gen_policy_docs.py; edit policy-prose.yaml, not this -->

| | |
| :--- | :--- |
| **Type** | `rule` |
| **On Claude Code** | blocks — refuses a matched shell command before it runs. If the hook errors, the action goes through (measured) |
| **Manifest tier** | `enforcement: advise` (propagation and index ranking; not what it blocks) |
| **Mechanism** | guard script `block-pip-system-override.py` |
| **Reaches** | `best-effort` on Claude Code, `enforceable` on Cursor, once `chock sync` has run — the tool call is refused before it runs, on a hook that is actually wired up. Claude Code's PreToolUse fails **open**, so a crashed hook silently allows; Cursor's can be told to fail closed, but does not by default |
| **Compiles to** | `pre-tool-use`, `ambient-rule` |
| **Eval cases** | 67 total, 67 executable |
| **Enabled by default** | yes |

<!-- generated:end -->

## What it is about

Best-effort guard: refuses pip's system-packages override and pip run as root. It refuses --break-system-packages on pip, pip3, python -m pip, py -m pip and uv pip, PIP_/UV_BREAK_SYSTEM_PACKAGES set truthy, pip config set or a pip.conf/pip.ini write of it, and sudo, doas or pkexec pip install or uninstall. Allows virtualenvs, --user, venv, pipx, uv pip --system, apt, download, --dry-run. Misses: su -c, scripts, aliases, outside variables, CI. A sudo on a venv's own pip is refused. No waiver.

## What it solves

An agent that pip refuses to install into the operating system's Python and then forces it with `--break-system-packages`, `PIP_BREAK_SYSTEM_PACKAGES` or `sudo pip`: the packages replace files the system's own tools use, and the damage shows up later and elsewhere.

## How it works

A guard script, `implementations/block-pip-system-override.py`, run before the agent executes a Bash command. It inspects the proposed command and exits non-zero to refuse it.

The rule text ships alongside, so an agent reading its context knows the constraint before it proposes the command rather than only after being refused:

```text
never(pip(install|uninstall) via pip|pip3|python_-m_pip|py_-m_pip|uv_pip): --break-system-packages|PIP_BREAK_SYSTEM_PACKAGES=truthy|UV_BREAK_SYSTEM_PACKAGES=truthy|config_set(break-system-packages)|write(pip.conf|pip.ini: break-system-packages); never: sudo|doas|pkexec pip(install|uninstall)
allow: virtualenv|pip_--user|python_-m_venv|pipx|uv_pip_--system|sudo_apt_python3-pkg|pip_download|pip_--dry-run; on_refusal: venv(python -m venv .venv)|pipx|--user; ask_person  # no waiver
```

## Which primitive it becomes

A **PreToolUse guard**. `recompile` writes `.chock/compiled/block-pip-system-override/pre-tool-use/pretooluse.json`, and `install-hooks` merges it into `.claude/settings.json` so the agent consults the guard script before running a Bash command. Until that install runs, the fragment is compiled and enforces nothing, and coverage says so.

## Installing it

```bash
chock add block-pip-system-override
chock sync .
```

Or [Open in the chock.sh builder](https://chock.sh/coding/builder/#s=eyJzY2hlbWEiOjIsImNsaWVudCI6ImNsYXVkZS1jb2RlIiwiYnVuZGxlIjp7InZlcnNpb24iOiIxLjAuMCJ9LCJjYXRhbG9nIjp7InNvdXJjZSI6Imh0dHBzOi8vZ2l0aHViLmNvbS9vcGVuLWNvZGVyLWFpL2Nob2NrLWNhdGFsb2ciLCJyZWYiOiJmMmUwMWEyZDAwMjJiNWJlNDlmZmM4ZWVkMjBkN2VkMTgxZWFiZjExIn0sInBvbGljaWVzIjpbeyJmcm9tIjoiY2F0YWxvZyIsImlkIjoiYmxvY2stcGlwLXN5c3RlbS1vdmVycmlkZSIsInZlcnNpb24iOiIwLjEuMSIsInNoYTI1NiI6IjQwMGIxYjM2OWUxM2MyOGQ3N2NmNWMzMTYyZDg0NjQzYjk1MzhjNWZhZDdjZTBlN2IxZjI3ZmNkZGQyNzI4NGMifV19): this policy preselected for Claude Code, one merged plugin, installed with `chock install --selection <code> --apply`.

Or copy the folder — it does the same thing, byte for byte:

```bash
cp -r base/block-pip-system-override  <your-repo>/.agents/policies/block-pip-system-override
cd <your-repo> && chock sync --repo .
```

## Customising it

Nothing to configure and no waiver: no variable an agent can set lifts the refusal, and a person who means it runs the command from their own shell. The refusal names the way out: a virtualenv (`python -m venv .venv`), `pipx`, or `pip install --user`.

Once copied, the policy is **yours**. `recompile` reads your copy as the source, so an edit reaches the compiled artifact and changes what actually happens. Nothing upstream overwrites it; re-copying from this repo is an explicit act.

After any edit:

```bash
chock sync --repo .   # rebuild the compiled artifact
chock check           # check it still conforms
chock check --only evals block-pip-system-override
```

---

[Adoption transcript](adoption.md) — the output of installing exactly this policy into an empty repository, re-derived in CI so it cannot go stale.

Source: [`base/block-pip-system-override/`](../../base/block-pip-system-override/) · [all policies](../README.md)

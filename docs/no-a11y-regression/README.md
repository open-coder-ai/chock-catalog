# Keep Accessibility From Regressing

`no-a11y-regression` · rule · enforces

<!-- generated:start — tools/gen_policy_docs.py; edit policy-prose.yaml, not this -->

| | |
| :--- | :--- |
| **Type** | `rule` |
| **On Claude Code** | blocks — blocks on an agent's file writes and at turn end. Where its description says it asks, it asks at the write and refuses at turn end, because this client cannot prompt there. If the hook errors, the action goes through (measured) |
| **Manifest tier** | `enforcement: block` (propagation and index ranking; not what it blocks) |
| **Mechanism** | commit-time guard script `no-a11y-regression-pre-commit.py` + tool-use script gate |
| **Reaches** | `enforced-at-commit` — the script exits non-zero and the commit does not happen; also judged at tool use, `best-effort` once `chock sync` has run (a crashed hook fails open) |
| **Compiles to** | `git-hook`, `ambient-rule` |
| **Eval cases** | 20 total, 19 executable |
| **Enabled by default** | yes |

<!-- generated:end -->

## What it is about

trigger: remediating accessibility, editing markup, emptying or removing an alt, aria-label, label or lang that an element already had, deleting a flagged element. avoid: breaking a requirement the previous revision met; interrupting a correct fix. Misses: a name lost in a move to another file, weak names (these warn), Thymeleaf th:attr, constant JSX expressions, a wrapper name shared by two inputs, Tooltip props read as a name, elements with no id or data-testid (they cannot be waived), a renamed file's waiver path, and file types it does not read (ERB, JSP, MDX, Jinja, Twig, Liquid, Razor, Lit, Pug); full list: known_misses in data/element_requirements.json. Not production-grade: caught 36 of 51 regressions and refused 3 of 58 correct changes (1 of 4 probes) on the 154 pairs of the 2026-11-15 hardening review, measured 2026-11-29; the 3 and the 1 pass with a waiver. A person records an intended change in .chock/a11y-waivers.json, in their own commit; an agent never writes it.

## What it solves

An agent remediating accessibility can make it worse while the report says it improved. Emptying an existing `alt` to `alt=""` produces no violation at all -- empty alt is the correct marking for a decorative image, so every checker passes it -- and deleting a flagged element scores as a resolved violation. Both transitions are invisible to any tool that diffs violations rather than state, which is every tool in this space.

## How it works

A guard script, `implementations/no-a11y-regression-pre-commit.py`, run by the git hook at every commit with no arguments. It reads the staged revision of each file from git and exits non-zero to refuse the commit.

A `script` gate also runs at tool use, on what a write would leave and on what the turn left at its end. That point is best-effort: it needs the agent's hook installed and fails open if the hook crashes. The commit is the enforced point.

The rule text ships alongside, so an agent reading its context knows the constraint before it stages the change rather than only after being refused:

```text
never(break): name|lang an element already had -- remove, empty(alt=""), aria-hidden, role=presentation|none; never(resolve_violation_by): delete(element)
on(name_added): record, never_ask; alt="" asserts decorative and only its author may retract a description; present -> present (reworded label) is a copy decision, stay silent
```

## Which primitive it becomes

A **commit-time guard script**. `recompile` registers `implementations/no-a11y-regression-pre-commit.py` under `.git/hooks/pre-commit.d/`, and the hook runs it at every commit (a commit-msg script gets git's message file as its one argument, any other none). The script reads the change from git itself and exits non-zero to refuse; the rule text compiles to `ambient-rule` beside it, so the agent knows the constraint before the commit is refused.

## Installing it

```bash
chock add no-a11y-regression
chock sync .
```

Or [Open in the chock.sh builder](https://chock.sh/coding/builder/#s=eyJzY2hlbWEiOjIsImNsaWVudCI6ImNsYXVkZS1jb2RlIiwiYnVuZGxlIjp7InZlcnNpb24iOiIxLjAuMCJ9LCJjYXRhbG9nIjp7InNvdXJjZSI6Imh0dHBzOi8vZ2l0aHViLmNvbS9vcGVuLWNvZGVyLWFpL2Nob2NrLWNhdGFsb2ciLCJyZWYiOiIzNjQ4YjE0M2ExNmI3YWNjYzljMTFjMTU0MDFmNGE0ZGZhMGRjYWMxIn0sInBvbGljaWVzIjpbeyJmcm9tIjoiY2F0YWxvZyIsImlkIjoibm8tYTExeS1yZWdyZXNzaW9uIiwidmVyc2lvbiI6IjEuNi4wIiwic2hhMjU2IjoiMDgxYmQ2OTdiZjQ3Yjg2MmY5N2VlNTJmMWQyZGY0Y2ZlN2NmYmE1ZmY4YjMwODgwNzk4NTFkMWMyYTg2ZTFmNyJ9XX0): this policy preselected for Claude Code, one merged plugin, installed with `chock install --selection <code> --apply`.

Or copy the folder — it does the same thing, byte for byte:

```bash
cp -r base/no-a11y-regression  <your-repo>/.agents/policies/no-a11y-regression
cd <your-repo> && chock sync --repo .
```

## Customising it

The rule names the two transitions and the silence rule; it carries no element table, because no conformance claim is made. Run a checker for detection, and keep the review of added names in the pull request where a person already reads the diff. The mechanism that decides these transitions deterministically is prototyped at open-coder-ai/org-plan, `prototypes/a11y-guard` -- it is not wired as a guard here, because no adapter passes file content to one.

Once copied, the policy is **yours**. `recompile` reads your copy as the source, so an edit reaches the compiled artifact and changes what actually happens. Nothing upstream overwrites it; re-copying from this repo is an explicit act.

After any edit:

```bash
chock sync --repo .   # rebuild the compiled artifact
chock check           # check it still conforms
chock check --only evals no-a11y-regression
```

---

[Adoption transcript](adoption.md) — the output of installing exactly this policy into an empty repository, re-derived in CI so it cannot go stale.

Source: [`base/no-a11y-regression/`](../../base/no-a11y-regression/) · [all policies](../README.md)

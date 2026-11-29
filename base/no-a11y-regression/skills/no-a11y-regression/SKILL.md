---
name: no-a11y-regression
description: "trigger: remediating accessibility, editing markup, emptying or removing an alt, aria-label, label or lang that an element already had, deleting a flagged element. avoid: breaking a requirement the previous revision met; interrupting a correct fix. Misses: a name lost in a move to another file, weak names (these warn), Thymeleaf th:attr, constant JSX expressions, a wrapper name shared by two inputs, Tooltip props read as a name, elements with no id or data-testid (they cannot be waived), a renamed file's waiver path, and file types it does not read (ERB, JSP, MDX, Jinja, Twig, Liquid, Razor, Lit, Pug); full list: known_misses in data/element_requirements.json. Not production-grade: caught 36 of 51 regressions and refused 3 of 58 correct changes (1 of 4 probes) on the 154 pairs of the 2026-11-15 hardening review, measured 2026-11-29; the 3 and the 1 pass with a waiver. A person records an intended change in .chock/a11y-waivers.json, in their own commit; an agent never writes it."
metadata:
  chock.artifact: rule
  chock.enforcement: block
  chock.coverage_without_chock: advisory
---

# Keep Accessibility From Regressing

trigger: remediating accessibility, editing markup, emptying or removing an alt, aria-label, label or lang that an element already had, deleting a flagged element. avoid: breaking a requirement the previous revision met; interrupting a correct fix. Misses: a name lost in a move to another file, weak names (these warn), Thymeleaf th:attr, constant JSX expressions, a wrapper name shared by two inputs, Tooltip props read as a name, elements with no id or data-testid (they cannot be waived), a renamed file's waiver path, and file types it does not read (ERB, JSP, MDX, Jinja, Twig, Liquid, Razor, Lit, Pug); full list: known_misses in data/element_requirements.json. Not production-grade: caught 36 of 51 regressions and refused 3 of 58 correct changes (1 of 4 probes) on the 154 pairs of the 2026-11-15 hardening review, measured 2026-11-29; the 3 and the 1 pass with a waiver. A person records an intended change in .chock/a11y-waivers.json, in their own commit; an agent never writes it.

```
never(break): name|lang an element already had -- remove, empty(alt=""), aria-hidden, role=presentation|none; never(resolve_violation_by): delete(element)
on(name_added): record, never_ask; alt="" asserts decorative and only its author may retract a description; present -> present (reworded label) is a copy decision, stay silent
```

This skill is advisory: the client reading it has no mechanism to enforce it. The same policy compiled by `chock` can refuse a change at commit; blocks on an agent's file writes and at turn end. See https://github.com/open-coder-ai/chock

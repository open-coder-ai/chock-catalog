---
name: no-a11y-regression
description: "trigger: remediating accessibility, editing markup, emptying or removing an alt, aria-label, label or lang that an element already had, deleting a flagged element. avoid: breaking a requirement the previous revision met; interrupting a correct fix. Misses: a name lost while an element moves to another file, a new element or a supplied name that is weak (these warn and do not block), Thymeleaf th:attr, which sets several attributes at once, one wrapper naming two inputs that each lost the name, a stretch of edits too long to align, which pairs by tag order, files it does not read (ERB helpers, JSP, Markdown and MDX, .j2 .njk .twig .liquid and .cshtml templates, Lit templates in .js and .ts, and Pug), the constant expressions alt={\" \"} (blanks), alt={void 0}, alt={false} and alt={('')}, a Tooltip text prop around an icon, which it reads as lending a name, an element with no id or data-testid, which cannot be waived until it has one, and a waiver's file, which is the path as printed (a rename is judged under its new path). Not production-grade: caught 36 of 51 regressions and refused 3 of 58 correct changes (and 1 of 4 probes) on the 154 pairs of the 2026-11-15 hardening review, measured 2026-11-29; the 3 and the 1 pass with a waiver. Known gaps beyond Misses: an icon component whose own children hide its name, and an alt removed in some forms. A person records an intended change in .chock/a11y-waivers.json, in their own commit; an agent never writes it."
metadata:
  chock.artifact: rule
  chock.enforcement: block
  chock.coverage_without_chock: advisory
---

# Keep Accessibility From Regressing

trigger: remediating accessibility, editing markup, emptying or removing an alt, aria-label, label or lang that an element already had, deleting a flagged element. avoid: breaking a requirement the previous revision met; interrupting a correct fix. Misses: a name lost while an element moves to another file, a new element or a supplied name that is weak (these warn and do not block), Thymeleaf th:attr, which sets several attributes at once, one wrapper naming two inputs that each lost the name, a stretch of edits too long to align, which pairs by tag order, files it does not read (ERB helpers, JSP, Markdown and MDX, .j2 .njk .twig .liquid and .cshtml templates, Lit templates in .js and .ts, and Pug), the constant expressions alt={" "} (blanks), alt={void 0}, alt={false} and alt={('')}, a Tooltip text prop around an icon, which it reads as lending a name, an element with no id or data-testid, which cannot be waived until it has one, and a waiver's file, which is the path as printed (a rename is judged under its new path). Not production-grade: caught 36 of 51 regressions and refused 3 of 58 correct changes (and 1 of 4 probes) on the 154 pairs of the 2026-11-15 hardening review, measured 2026-11-29; the 3 and the 1 pass with a waiver. Known gaps beyond Misses: an icon component whose own children hide its name, and an alt removed in some forms. A person records an intended change in .chock/a11y-waivers.json, in their own commit; an agent never writes it.

```
never(break): name|lang an element already had -- remove, empty(alt=""), aria-hidden, role=presentation|none; never(resolve_violation_by): delete(element)
on(name_added): record, never_ask; alt="" asserts decorative and only its author may retract a description; present -> present (reworded label) is a copy decision, stay silent
```

This skill is advisory: the client reading it has no mechanism to enforce it. The same policy compiled by `chock` can refuse a change at commit; blocks on an agent's file writes and at turn end. See https://github.com/open-coder-ai/chock

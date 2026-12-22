---
name: protect-commit-privacy
description: "Keeps the development conversation out of git history. Refuses `git commit` and `gh pr create|edit` whose message, title or body talks about the request or the chat (session link, 'the user asked'); -m/-t/-b, -F/--body-file, heredocs, cd, sh -c, sudo and env are read. A commit-msg hook does the same. Deny-list of phrasings: a paraphrase passes, as does 'when the user asked'. No waiver: a person changes MARKERS in the guard; an agent asks the person."
metadata:
  chock.artifact: rule
  chock.enforcement: advise
  chock.coverage_without_chock: advisory
---

# Protect Commit Privacy

Keeps the development conversation out of git history. Refuses `git commit` and `gh pr create|edit` whose message, title or body talks about the request or the chat (session link, 'the user asked'); -m/-t/-b, -F/--body-file, heredocs, cd, sh -c, sudo and env are read. A commit-msg hook does the same. Deny-list of phrasings: a paraphrase passes, as does 'when the user asked'. No waiver: a person changes MARKERS in the guard; an agent asks the person.

```
commit_message|pr_description: describe(change); never(narrate: conversation|plan|who_asked|user_quotes|session_refs|internal_doc_paths)
if(marker_hit|sensitive_context): ask_person before(commit); no_waiver(person removes phrase from MARKERS); never(edit MARKERS)  # history is published forever
```

This skill is advisory: the client reading it has no mechanism to enforce it. The same policy compiled by `chock` can refuse an agent's shell command before it runs and a change at commit-msg. See https://github.com/open-coder-ai/chock

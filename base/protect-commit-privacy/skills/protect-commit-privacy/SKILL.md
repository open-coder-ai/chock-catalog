---
name: protect-commit-privacy
description: "Keeps the development conversation out of git history. Refuses commit, tag, PR, issue or release text that reports the request or the chat (session link, 'the user asked' opening a clause), in git and gh commands and, for commits, at commit-msg. English phrasings only: a paraphrase or another language passes, as does text the command does not show (editor, alias, script, -C). Reword to describe the change; if the phrase is product text, a person changes MARKERS."
metadata:
  chock.artifact: rule
  chock.enforcement: advise
  chock.coverage_without_chock: advisory
---

# Protect Commit Privacy

Keeps the development conversation out of git history. Refuses commit, tag, PR, issue or release text that reports the request or the chat (session link, 'the user asked' opening a clause), in git and gh commands and, for commits, at commit-msg. English phrasings only: a paraphrase or another language passes, as does text the command does not show (editor, alias, script, -C). Reword to describe the change; if the phrase is product text, a person changes MARKERS.

```
commit_message|pr_description: describe(change); never(narrate: conversation|plan|who_asked|user_quotes|session_refs|internal_doc_paths)
if(marker_hit): reword(describe the change); if(phrase is product text | sensitive_context): ask_person; no_waiver; never(edit MARKERS)  # history is published forever
```

This skill is advisory: the client reading it has no mechanism to enforce it. The same policy compiled by `chock` can refuse an agent's shell command before it runs and a change at commit-msg. See https://github.com/open-coder-ai/chock

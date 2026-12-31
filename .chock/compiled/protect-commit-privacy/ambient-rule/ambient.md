<!-- chock:hooks:start (compiled by chock -- edit .agents/policies/protect-commit-privacy/) -->
```
commit_message|pr_description: describe(change); never(narrate: conversation|plan|who_asked|user_quotes|session_refs|internal_doc_paths)
if(marker_hit): reword(describe the change); if(phrase is product text | sensitive_context): ask_person; no_waiver; never(edit MARKERS)  # history is published forever
```
<!-- chock:hooks:end -->

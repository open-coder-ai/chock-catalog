<!-- chock:hooks:start (compiled by chock -- edit .agents/policies/scan-secrets/) -->
```
on(commit|tool_use): ask(content_regex) scan=added_lines forbidden_path_regex(regex) allowlist_pragma=#\s*pragma:\s*allowlist\s+secret content_pattern(regex)
The files listed hold a value shaped like a credential, or are files that usually hold one. It may be made up: if it is not a real secret, say yes; the check on GitHub still fails on it. If it is real, remove it and change (rotate) it. For a stand-in value, write ${SECRET_VALUE}; a file asked about by its name stays asked about. '# pragma: allowlist secret' on the same line marks a documented test fixture; in the agent (tool use, the turn's end) it counts only when that exact line is already committed in HEAD, so an agent asks a person rather than writing the pragma itself.
```
<!-- chock:hooks:end -->

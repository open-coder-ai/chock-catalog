---
name: scan-secrets
description: "Asks a person while they work, fails the check on GitHub: vendor tokens (AWS, GitHub, Slack, OpenAI), JWTs, private-key blocks, named key/token/secret/password values, URI and Authorization literals, Azure keys, CLI password flags, npm/netrc/docker/kube/WordPress lines; files by name (.env*, .key, key stores, SSH keys, tfstate, browser stores). Allows AWS's example keys, a command password beside a loopback host, sort.key. Misses: passwords under 12 characters outside commands and credential files, XML elements, entropy, checksums, cards, JSON and kubeconfig structure, Stripe test keys, a harmless .env (asked), ALL_CAPS or stock-word credential-file values, fc/xai keys in a path, split or encoded values, unlisted names, spaces in quotes, headerless .pem, references, placeholders, expressions. Nobody to answer: a client without ask denies, a person's commit is refused until they run the command named, turn end warns, CI fails. Runs: commit, agent write, turn end, CI. Pragma same line; agent: only if in HEAD; MCP gateway: never."
metadata:
  chock.artifact: hook
  chock.enforcement: block
  chock.coverage_without_chock: advisory
---

# Scan Secrets

Asks a person while they work, fails the check on GitHub: vendor tokens (AWS, GitHub, Slack, OpenAI), JWTs, private-key blocks, named key/token/secret/password values, URI and Authorization literals, Azure keys, CLI password flags, npm/netrc/docker/kube/WordPress lines; files by name (.env*, .key, key stores, SSH keys, tfstate, browser stores). Allows AWS's example keys, a command password beside a loopback host, sort.key. Misses: passwords under 12 characters outside commands and credential files, XML elements, entropy, checksums, cards, JSON and kubeconfig structure, Stripe test keys, a harmless .env (asked), ALL_CAPS or stock-word credential-file values, fc/xai keys in a path, split or encoded values, unlisted names, spaces in quotes, headerless .pem, references, placeholders, expressions. Nobody to answer: a client without ask denies, a person's commit is refused until they run the command named, turn end warns, CI fails. Runs: commit, agent write, turn end, CI. Pragma same line; agent: only if in HEAD; MCP gateway: never.

```
on(commit|tool_use): ask(content_regex) scan=added_lines forbidden_path_regex(regex) allowlist_pragma=#\s*pragma:\s*allowlist\s+secret content_pattern(regex)
The files listed hold a value shaped like a credential, or are files that usually hold one. It may be made up: if it is not a real secret, say yes; the check on GitHub still fails on it. If it is real, remove it and change (rotate) it. For a stand-in value, write ${SECRET_VALUE}; a file asked about by its name stays asked about. '# pragma: allowlist secret' on the same line marks a documented test fixture; in the agent (tool use, the turn's end) it counts only when that exact line is already committed in HEAD, so an agent asks a person rather than writing the pragma itself.
```

This skill is advisory: the client reading it has no mechanism to enforce it. The same policy compiled by `chock` asks at commit, on an agent's file writes and at turn end. See https://github.com/open-coder-ai/chock

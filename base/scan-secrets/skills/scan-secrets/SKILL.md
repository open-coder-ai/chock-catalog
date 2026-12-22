---
name: scan-secrets
description: "Blocks credentials: vendor tokens (AWS, GitHub, Slack, OpenAI, Groq, ...), JWTs, private-key and PGP blocks, named key/token/secret/password values (JSON, YAML, env, HCL, XML, code), URI creds, Authorization literals, Azure keys and SAS, CLI password flags, npm/netrc/docker/kube/WordPress lines; files by name (.env*, .key, key stores, SSH keys, tfstate, browser stores). Allows AWS's example keys, a command password beside a loopback host, sort.key. Misses: any harmless-.env exception (all are refused), entropy, checksums, cards, JSON and kubeconfig structure, Stripe test keys, split or encoded values, unlisted names and tools, quoted values with spaces, a .pem with no header, reference-, placeholder- or expression-like values. Runs: commit, agent write, turn end. Pragma same line; agent: only if in HEAD; MCP gateway: never."
metadata:
  chock.artifact: hook
  chock.enforcement: block
  chock.coverage_without_chock: advisory
---

# Scan Secrets

Blocks credentials: vendor tokens (AWS, GitHub, Slack, OpenAI, Groq, ...), JWTs, private-key and PGP blocks, named key/token/secret/password values (JSON, YAML, env, HCL, XML, code), URI creds, Authorization literals, Azure keys and SAS, CLI password flags, npm/netrc/docker/kube/WordPress lines; files by name (.env*, .key, key stores, SSH keys, tfstate, browser stores). Allows AWS's example keys, a command password beside a loopback host, sort.key. Misses: any harmless-.env exception (all are refused), entropy, checksums, cards, JSON and kubeconfig structure, Stripe test keys, split or encoded values, unlisted names and tools, quoted values with spaces, a .pem with no header, reference-, placeholder- or expression-like values. Runs: commit, agent write, turn end. Pragma same line; agent: only if in HEAD; MCP gateway: never.

```
on(commit|tool_use): block(content_regex) scan=added_lines forbidden_path_regex(regex) allowlist_pragma=#\s*pragma:\s*allowlist\s+secret content_pattern(regex)
Potential secret detected in this change. Remove credentials and rotate any exposed keys. '# pragma: allowlist secret' on the same line marks a documented test fixture; in the agent (tool use, the turn's end) it counts only when that exact line is already committed in HEAD, so an agent asks a person rather than writing the pragma itself.
```

This skill is advisory: the client reading it has no mechanism to enforce it. The same policy compiled by `chock` blocks at commit, on an agent's file writes and at turn end. See https://github.com/open-coder-ai/chock

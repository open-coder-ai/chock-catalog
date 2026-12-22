---
name: agent-devenv-autoexec
description: "Blocks a write that makes a dev tool download and run, run encoded text or another agent folder's script; asks for any other command a tool runs by itself (agent hooks, status line, helpers, folder open, container init) and off-machine HTTP hooks. Also blocks auto-approve, trust off, redirecting env, git exec keys; asks for .envrc, mise, husky, lefthook. Ordinary env is silent. Commit, agent write, turn's end; additions only. Misses interpreted code and unlisted files."
metadata:
  chock.artifact: rule
  chock.enforcement: block
  chock.coverage_without_chock: advisory
---

# Flag Dev Tools That Run Code on Open

Blocks a write that makes a dev tool download and run, run encoded text or another agent folder's script; asks for any other command a tool runs by itself (agent hooks, status line, helpers, folder open, container init) and off-machine HTTP hooks. Also blocks auto-approve, trust off, redirecting env, git exec keys; asks for .envrc, mise, husky, lefthook. Ordinary env is silent. Commit, agent write, turn's end; additions only. Misses interpreted code and unlisted files.

```
devenv_autoexec: never(add): download-and-run|encoded command|script of another agent's folder|auto-approval|trust off|redirecting env|git exec key
ask_person(add): agent hook(any event)|statusLine|helper|folder open|container init|off-machine http hook|.envrc|mise|git hook; ordinary env: free
```

This skill is advisory: the client reading it has no mechanism to enforce it. The same policy compiled by `chock` blocks at commit, on an agent's file writes and at turn end. See https://github.com/open-coder-ai/chock

---
name: agent-devenv-autoexec
description: "Blocks a write that makes a dev tool download and run, run encoded text or another agent folder's script; asks for other commands on session start, folder open or container init; silent on other hooks, status line, ordinary env. Also blocks auto-approve, trust off, redirecting env, git exec keys; asks for .envrc, mise, husky, lefthook. Commit, agent write, turn's end; additions only. Misses interpreted code, unlisted files, HTTP hooks after start."
metadata:
  chock.artifact: rule
  chock.enforcement: block
  chock.coverage_without_chock: advisory
---

# Flag Dev Tools That Run Code on Open

Blocks a write that makes a dev tool download and run, run encoded text or another agent folder's script; asks for other commands on session start, folder open or container init; silent on other hooks, status line, ordinary env. Also blocks auto-approve, trust off, redirecting env, git exec keys; asks for .envrc, mise, husky, lefthook. Commit, agent write, turn's end; additions only. Misses interpreted code, unlisted files, HTTP hooks after start.

```
devenv_autoexec: never(add): download-and-run|encoded command|script of another agent's folder|auto-approval|trust off|redirecting env|git exec key
ask_person(add): command on session start|folder open|container init|.envrc|mise|git hook; other agent hooks, statusLine, ordinary env: free
```

This skill is advisory: the client reading it has no mechanism to enforce it. The same policy compiled by `chock` blocks at commit, on an agent's file writes and at turn end. See https://github.com/open-coder-ai/chock

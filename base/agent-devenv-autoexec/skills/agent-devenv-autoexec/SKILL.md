---
name: agent-devenv-autoexec
description: "Blocks a write that makes a dev tool download and run (incl. unpinned npx/uvx), run encoded text or another agent folder's script; asks for other self-run commands (hooks, status line, helpers, folder open, container init), showing each: decode tricks, built names, clone-then-run are asked, not blocked. Also blocks auto-approve, trust off, redirecting env, git exec keys; asks for .envrc, husky. Additions only. Misses interpreted code, unlisted files."
metadata:
  chock.artifact: rule
  chock.enforcement: block
  chock.coverage_without_chock: advisory
---

# Flag Dev Tools That Run Code on Open

Blocks a write that makes a dev tool download and run (incl. unpinned npx/uvx), run encoded text or another agent folder's script; asks for other self-run commands (hooks, status line, helpers, folder open, container init), showing each: decode tricks, built names, clone-then-run are asked, not blocked. Also blocks auto-approve, trust off, redirecting env, git exec keys; asks for .envrc, husky. Additions only. Misses interpreted code, unlisted files.

```
devenv_autoexec: never(add): download-and-run|encoded command|script of another agent's folder|auto-approval|trust off|redirecting env|git exec key
ask_person(add): agent hook(any event)|statusLine|helper|folder open|container init|off-machine http hook|.envrc|mise|git hook; ordinary env: free
```

This skill is advisory: the client reading it has no mechanism to enforce it. The same policy compiled by `chock` blocks at commit, on an agent's file writes and at turn end. See https://github.com/open-coder-ai/chock

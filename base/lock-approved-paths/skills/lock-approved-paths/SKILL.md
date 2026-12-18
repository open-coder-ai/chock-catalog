---
name: lock-approved-paths
description: "Refuses an edit, delete or rename of a path listed in .chock/approved-paths (globs, one per line; approved acceptance tests first), at commit, in CI and at an agent's write. The list is read from HEAD, and in CI from the base branch, never the candidate's own copy. Adding a file, editing an unlisted path and a person's commit that updates the list are silent. An agent's change to the list is refused. Misses: a shell delete before commit, a path reached through a symlink, case-folded names."
metadata:
  chock.artifact: hook
  chock.enforcement: block
  chock.coverage_without_chock: advisory
---

# Lock Approved Paths

Refuses an edit, delete or rename of a path listed in .chock/approved-paths (globs, one per line; approved acceptance tests first), at commit, in CI and at an agent's write. The list is read from HEAD, and in CI from the base branch, never the candidate's own copy. Adding a file, editing an unlisted path and a person's commit that updates the list are silent. An agent's change to the list is refused. Misses: a shell delete before commit, a path reached through a symlink, case-folded names.

This skill is advisory: the client reading it has no mechanism to enforce it. The same policy compiled by `chock` can refuse an agent's file write before it happens, and blocks at commit and in CI. See https://github.com/open-coder-ai/chock

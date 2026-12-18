---
name: block-agent-pr-approve-merge
description: "Best-effort guard, friction not a boundary: refuses an agent approving or merging a pull request through gh. It refuses gh pr merge, gh pr review --approve, gh api calls to pulls/N/merge and to pulls/N/reviews with event APPROVE, and the GraphQL merge and approve mutations. Allows create, view, list, diff, checks, review --comment, and API reads. curl or a script walks past it: the token's scope and the repo's rules are the control. No waiver."
metadata:
  chock.artifact: rule
  chock.enforcement: advise
  chock.coverage_without_chock: advisory
---

# Block Agent PR Approve and Merge

Best-effort guard, friction not a boundary: refuses an agent approving or merging a pull request through gh. It refuses gh pr merge, gh pr review --approve, gh api calls to pulls/N/merge and to pulls/N/reviews with event APPROVE, and the GraphQL merge and approve mutations. Allows create, view, list, diff, checks, review --comment, and API reads. curl or a script walks past it: the token's scope and the repo's rules are the control. No waiver.

```
never(gh): pr merge|pr review --approve|api(PUT|POST|fields) pulls/N/merge|api pulls/N/reviews event=APPROVE|api graphql(mergePullRequest|enablePullRequestAutoMerge|addPullRequestReview APPROVE)
allow: pr create|view|list|diff|checks|review --comment|review --request-changes|api GET; on_refusal: leave_pr_open; say_ready_for_review; person_merges  # no waiver; real control = token scope + repo rules
```

This skill is advisory: the client reading it has no mechanism to enforce it. The same policy compiled by `chock` can refuse an agent's shell command before it runs. See https://github.com/open-coder-ai/chock

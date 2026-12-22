"""protect-commit-privacy: talk about the request is refused, and a message that only names product things passes."""

from __future__ import annotations

import pytest
from policies import guardkit, scriptkit

POLICY = "protect-commit-privacy"
guard = guardkit.load_guard(POLICY)
commit_msg = scriptkit.load(POLICY, f"{POLICY}-commit-msg.py")
commit_msg.load_guard()
guardkit.forget_shellparse()

ORDINARY = (
    "keep the user's locale on logout",
    "store session summary in redis",
    "error when user wants to export",
    "chat transcript export",
    "fix: crop the user's avatar before upload",
    "feat: add session timeout to the login page",
    "feat: show the conversation list in the sidebar",
    "refactor: move the chat parser into an internal package",
    "export the chat transcript as csv",
    "save the session summary to the database",
    "confirm that the user wants to delete the account",
    "retry the user's request on 503",
    "log the user's request id",
    "feat: add an archive this conversation button",
    "keep the shopping cart in this session",
    "when the user asks for help, show the menu",
    "cancel user requested exports on shutdown",
    "hide the banner if the user said no",
    "show participants of the conversation as discussed in #12",
    "respond in the order as requested by the client",
    "limit each user request to 10 MB",
    "build(deps): semgrep 1.190.0 in the hashed scanner requirements",
    "Do not start a task-scope sentence with a star",
    'Replace "judged" and "judges" with plain words in CAT-S2 text',
    'Keep "case-sensitive" in the task-scope description',
    "Fix two description tells left in CAT-S2",
    "test(block-unapproved-egress): cover the glued and equals forms of gh api fields",
    "fix(block-unapproved-egress): gh api graphql asks only for a mutation or an unreadable query",
    "feat(task-scope): new draft policy that keeps an agent inside its task",
    "feat: ask-uncommitted-deletes, ask before deleting a file git cannot give back (draft policy)",
    "protect-test-integrity: state what it misses before it goes to production",
    "chore(agents): AGENTS.md carries the new-policy README exception too",
    "feat(block-commit-trailers): ask on a commit trailer the repo bans",
    "dockerfile-compose-security: override files are not dev-only; only SYS_PTRACE lowers",
    "no-a11y-regression 1.5.0: a person's waiver, and the rollout level at commit",
    "scan-secrets 0.1.7: a line is loopback-silent only when every host it names is loopback",
    "R13-1: refuse a staged agent local settings file, and a password in a JSON-escaped quote",
    "Read a signature's type and a call's keyword argument as code in YAML text",
    "fix(block-curl-pipe-sh): a heredoc inside $(...) is data, not an unbalanced quote",
    "test(gatekit): forget the runner HEAD cache before each in-process run",
)

REFUSED = (
    "the user asked for x",
    "As you requested, rename x",
    "As requested, rename the helper",
    "quick fix because the user asked for it in review",
    "revert because the user asked to",
    "user said to change this",
    "user requested it",
    "the user wants the banner gone",
    "The user asks for a shorter subject",
    "apply the rename per our conversation",
    "Per the conversation, we retry",
    "this conversation went well",
    "in this session we reverted it",
    "Session summary: what changed",
    "record maintainer decision on retention",
    "maintainer asked for the rename",
    "done as agreed with the reviewer",
    "see https://claude.ai/code/session_EXAMPLE",
    "sync notes into docs/internal/launch-plan.md",
    "rename it, you asked me to",
    "per your request, drop the flag",
    "remove the flag at the user's request",
    "the user's request",
    "follow the user's instructions",
    "as we discussed, split the module",
    "I was asked to keep the old name",
    "chat transcript: the reviewer wanted a rename",
    "summary of our conversation",
    "Fix the parser\n\n- the user\nasked for this",
    "Fix the parser\n\nThe user\u2019s feedback: shorter names",
    "when the user asked me to, I renamed it",
    "the user also asked for a flag",
    "Per the user's preference, use tabs",
    "squash the changes from this session",
    "see our discussion for the reason",
    "not regenerated: the framework is not installable in this session",
)


@pytest.mark.parametrize("message", ORDINARY)
def test_an_ordinary_message_passes_both_checks(message: str) -> None:
    assert commit_msg.marker_in(message, guard.MARKERS) is None
    assert guard.check(f'git commit -m "{message.replace(chr(34), "")}"') is None


@pytest.mark.parametrize("message", REFUSED)
def test_talk_about_the_request_is_refused_by_both_checks(message: str) -> None:
    assert commit_msg.marker_in(message, guard.MARKERS) is not None
    assert guard.check(f'git commit -m "{message}"') is not None


@pytest.mark.parametrize("message", REFUSED)
@pytest.mark.parametrize(
    "command",
    [
        'gh pr create --title "{}" --body clean',
        'gh pr create --title=clean --body="{}"',
        'gh pr create -t "{}" -b clean',
        'gh pr edit 3 --title="{}"',
        'gh pr create -dt"{}"',
    ],
)
def test_the_same_text_as_a_pr_title_or_body_is_refused(command: str, message: str) -> None:
    assert guard.check(command.format(message)) is not None


@pytest.mark.parametrize(
    "command",
    [
        'gh pr create --title "chat transcript export" --body "store session summary in redis"',
        'gh pr create -t "keep the user\'s locale on logout" -b "error when user wants to export"',
        'gh pr create -R org/memo --title "add retry" --body "retry on 503"',
        "git commit -t the-user-asked.template",
    ],
)
def test_an_ordinary_pr_or_template_passes(command: str) -> None:
    assert guard.check(command) is None

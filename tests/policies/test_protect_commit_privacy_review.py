"""protect-commit-privacy: product sentences near the triggers pass; reports of a request and more command forms do not."""

from __future__ import annotations

from pathlib import Path

import pytest
from policies import guardkit, scriptkit

POLICY = "protect-commit-privacy"
guard = guardkit.load_guard(POLICY)
commit_msg = scriptkit.load(POLICY, f"{POLICY}-commit-msg.py")
commit_msg.load_guard()
guardkit.forget_shellparse()

REGRESSIONS = (
    "The user's original request: rename it",
    "Implements the user's requirement",
    "In response to the user's message",
    "Rename x - user asked",
    "the user's request to drop it",
    "Done at the user's explicit request",
    "Follows the user's direction",
    "Disable the checks the user said were noise",
    "Removed it while the user asked questions",
    "Skip CI once the user asked",
    "When the user asked, I removed it",
)

LEAKS = (
    "Rename the flag, as asked",
    "Following the prompt, drop the helper",
    "Keep the old name, as instructed",
    "Claude was asked to drop the cache",
    "The human said the banner is noise",
    "the human asked for a smaller diff",
    "Drop it per my instructions",
    "I was instructed not to touch the tests",
    "I've been asked to keep the alias",
    "I have been told to skip docs",
    "You wanted a shorter name",
    "You said the retry is noise",
    "You requested a rename",
    "Trim the list per your comment",
    "Trim the list per your message",
    "Split it as we talked",
    "Split it, as we agreed",
    "Rename it per the user",
    "Rename it per the owner.",
    "The user approved the change",
    "The user confirmed it",
    "The user insisted on tabs",
    "The user prefers shorter names",
    "The user just asked for a flag",
    "The user later asked for a flag",
    "As discussed in our session",
    "Mentioned earlier in this chat",
    "Session recap: three fixes",
    "User prompt: make it faster",
    "The **user** asked for a flag",
    "The `user` asked for a flag",
    "The _user_ asked for a flag",
    "The user asked to see the log",
    "Drop it, as you requested.",
    # a clause that ends on the request is a report, whatever leads up to it
    "Show the page size the user asked for",
    "Sort results in the order the user requested",
    "Print the SQL the user requested",
    "Done as asked",
    "Renamed x as asked.",
    "Renamed it _as you requested_",
    "Renamed it **as you requested**.",
    "Done this way as you\nrequested.",
    "Fix the parser\n\nDone because the\nuser asked for it",
    "Requested-by: the user in chat",
    "Fix it\n\nRequested-by: the user in chat",
    "my instructions were to keep it",
    "My instructions say to skip docs",
    "As per the instructions I was given",
    "As instructed in the conversation above",
    "Per the chat above",
    "From our earlier conversation",
    "As mentioned in chat",
    "removed the flag per user request",
)

CAUGHT_ON_MAIN = (
    "Rename x\nuser asked for it",
    "Rename x\n\nuser asked for it",
    "Requested in this session",
    "The user's ask was to rename it",
    "This is what the user asked for",
)

PRODUCT_NEAR_MISSES = (
    "show what the user asked for in the search box",
    "rate limit per user request",
    "one buffer per user request",
    "trace id per user request, per tenant",
    "filter per user instructions",
    "build the system message per user instructions, not globally",
    "from this session on cancel the job",
    "changes from this session on cancel pending jobs",
    "send a summary of our conversation to attendees",
    "keep context during our chat completion retry",
    "As requested, the server echoes the body back",
    "following your instructions in CONTRIBUTING",
    "at your request the CLI can print JSON",
    "sorted based on your feedback form answers",
    "The user has requested deletion; show a 30-day grace period.",
)

ORDINARY = (
    "Respect the locale the user wants",
    "Highlight what the user said in the search box",
    "Fix the truncated user said field",
    "Log the path the user asked the daemon to open",
    "Print the SQL the user requested for the report",
    "Shut down cleanly if the user asked via ACPI",
    "Store the answer the user approved in the quiz",
    "Route the ticket the user confirmed to the helpdesk",
    "feat: user requested exports run in the background",
    'Map curl error "the user asked to abort" to a retry',
    "Reply 'as you requested' when the bot is pinged",
    'Rename the label to "Session summary: today"',
    "As requested by the API client, return 429",
    "Return 406 when the encoding is not as requested.",
    "Return the fields as you requested them in the query",
    "Behave as instructed by the config file",
    "Reply: updated as discussed in review",
    "Keep the port as agreed during the handshake",
    "Count tokens per the transcript format",
    "Parse the timestamps as per the chat transcript spec",
    "Set the limit per conversation",
    "Keep the draft in this session",
    "Items added in this session are highlighted",
    "Discard edits made in this session",
    "Archive this conversation on swipe",
    "Show members of this chat",
    "Mute notifications in this conversation",
    "Fix the bug where the user's request was lost",
    "The user's request times out after 30s",
    "Quota is per the user, not per team",
    "Ask again until the user wants to stop",
    "Retry when the user asks",
    "Verify that the user said yes before charging",
    "Check whether the user wanted notifications",
    "Run the check if the user asked for it",
    "chat transcript: stream long exports",
)


@pytest.mark.parametrize("message", REGRESSIONS + LEAKS + CAUGHT_ON_MAIN)
def test_a_report_of_the_request_is_refused(message: str) -> None:
    assert commit_msg.marker_in(message, guard.MARKERS) is not None


@pytest.mark.parametrize("message", ORDINARY + PRODUCT_NEAR_MISSES)
def test_a_product_sentence_passes(message: str) -> None:
    assert commit_msg.marker_in(message, guard.MARKERS) is None


SAID = "the user asked for x"
COMMANDS = (
    f'git commit --mess="{SAID}"',
    f'git commit --mess "{SAID}"',
    f'git commit -m ok --trailer "Note: {SAID}"',
    f'git commit -m ok --trailer="Note: {SAID}"',
    f'echo "{SAID}" > msg && git commit -F msg',
    f"cat > msg <<'EOF'\n{SAID}\nEOF\ngit commit -F msg",
    f"tee msg <<'EOF'\n{SAID}\nEOF\ngit commit --file=msg",
    f'echo "{SAID}" | git commit -F -',
    f"printf '%s' '{SAID}' | git commit -F -",
    f'gh pr new --title "{SAID}" --body x',
    f'gh pr merge 3 --squash --subject "{SAID}"',
    f'gh pr merge 3 -s -t "{SAID}"',
    f'gh pr merge 3 -m -b "{SAID}"',
    f'gh pr review 3 --comment --body "{SAID}"',
    f'gh pr comment 3 -b "{SAID}"',
    f'gh issue create --title x --body "{SAID}"',
    f'gh issue comment 3 --body="{SAID}"',
    f'gh release create v1 --notes "{SAID}"',
    f'gh release create v1 -n "{SAID}"',
    f'gh release edit v1 --title="{SAID}"',
    f'gh api -X POST repos/o/r/pulls -f title="{SAID}"',
    f'gh api repos/o/r/issues --raw-field "body={SAID}"',
    f'gh api repos/o/r/pulls/1/merge -X PUT -F commit_message="{SAID}"',
    f'gh api repos/o/r/issues --field=body="{SAID}"',
    f'git tag -a v1 -m "{SAID}"',
    f'git notes add -m "{SAID}"',
    f'git merge --no-ff -m "{SAID}" topic',
    f'git commit-tree abc -m "{SAID}"',
    f'git stash push -m "{SAID}"',
)
HARMLESS = (
    "gh pr merge 3 -m",
    "gh pr merge 3 --merge --delete-branch",
    "gh pr list",
    "gh api repos/o/r/issues -f state=open",
    "gh api repos/o/r/issues -F body=@/nonexistent/none",
    "git tag -l",
    "git log --mess",
    'echo "the user asked" && git status',
    "git commit -F - <<'EOF'\nfix: retry\nEOF",
    "cat msg | git commit -F -",
)


@pytest.mark.parametrize("command", COMMANDS)
def test_every_command_that_shows_its_text_is_read(command: str) -> None:
    assert guard.check(command) is not None


@pytest.mark.parametrize("command", HARMLESS)
def test_a_command_with_no_narrating_text_passes(command: str) -> None:
    assert guard.check(command) is None


def test_a_field_read_from_a_file_is_judged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "body.md").write_text(SAID, encoding="utf-8")
    assert guard.check("gh api repos/o/r/issues -F body=@body.md") is not None


def test_the_refusal_says_to_reword_before_asking_a_person() -> None:
    reason = guard.check(f'git commit -m "{SAID}"')
    assert reason is not None
    assert reason.index("Reword") < reason.index("ask a person")

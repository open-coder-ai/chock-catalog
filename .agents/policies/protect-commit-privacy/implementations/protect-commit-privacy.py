#!/bin/sh
# fmt: off
"exec" "$(command -v python3 || command -v python)" "$0" "$@"
# fmt: on
# Refuse a commit message, or PR, issue, release or tag text, that reports the request or the conversation behind it.
# Reads the text the command line shows: git commit|tag|notes|merge|commit-tree|stash messages and trailers, gh
# pr|issue|release titles, bodies and notes, gh api text fields, a readable message file, one written earlier on the
# line, a heredoc and an echo piped to `-F -`. Best effort: a deny-list of English phrasings, narrow so that a product
# sentence passes. Not read: an editor, an alias, a script, a variable, --template, -C/--reuse-message, the web UI.

import os
import re
import shlex
import sys
from pathlib import Path

from chock_shellparse import Cmd, commands, git_parts

# A phrasing counts at the start of a clause: elsewhere "the user asked" describes what the software handles.
_HEAD = r"(?:^[^\w\n]*|[.;:!?,(]\s*|\s[-\u2013\u2014]+\s+)"
_CLAUSE = r"(?:" + _HEAD + r"|\b(?:because|as|since|so|and|but)\s+)"
_END = r"(?=\s*(?:$|[.,;:!)]))"
_ADVERB = r"(?:(?:also|explicitly|specifically|then|has|had|just|later)\s+)?"
_ASKED = r"(?:request|ask|instructions?|requirements?|feedback|wishes|direction)\b"
_THEIRS = r"the\s+user's\s+(?:(?:original|explicit|latest|earlier|initial|new)\s+)?"
_OURS = r"(?:conversation|chat|discussion)\b"
_STOP = r"(?=\s*(?:$|[.!?;]))"  # the sentence or line ends here
# "rate limit per user request" counts or scopes something; a bare "per user request" cannot be told from a report.
_COUNTED = "".join(
    f"(?<!{noun} )" for noun in ("limit", "limits", "quota", "count", "buffer", "id", "filter", "message", "cache", "log")
)

# Talk about the request or the conversation rather than the change. The session URL is the concrete leak this policy was
# hardened for: agent harnesses append a claude.ai/code/session link to PR bodies, publishing a private session
# identifier on a public repo forever. Case-insensitive, `^` and `$` per line; `hit` is what a refusal names.
MARKERS = (
    r"claude\.ai/code/session",
    r"docs/internal/",
    r"maintainer\s+(?:decision|asked)\b",
    r"\bas\s+agreed\s+with\b",
    # who asked: the user at the head of a clause, or behind a few forms that only a report takes
    _CLAUSE
    + r"(?P<hit>the\s+user\s+"
    + _ADVERB
    + r"(?:asked|asks|requested(?!\s+(?:deletion|erasure)\b)|requests|said|says|wants|wanted|insisted|prefers)\b)",
    r"\bthe\s+user\s+" + _ADVERB + r"(?:asked\s+for|wanted|requested)" + _STOP,
    _HEAD + r"(?P<hit>the\s+user's\s+ask)\s+(?:was|is)\b",
    r"^requested-by\s*:\s*the\s+user\b",
    _CLAUSE + r"(?P<hit>the\s+user\s+" + _ADVERB + r"(?:approved|confirmed)\b)"
    r"(?=\s*(?:$|[.,;:!)])|\s+(?:it|this|that|the\s+(?:change|plan|approach))\b)",
    r"(?:" + _HEAD + r"|\b(?:because|as|since)\s+)(?P<hit>user\s+" + _ADVERB + r"(?:asked|requested|said|wants|wanted)"
    r"\b)(?=\s*(?:$|[.,;:!)])|\s+(?:to|it|this|that|me|us|for)\b)",
    r"\b(?:when|while|once|until)\s+(?:the\s+)?user\s+(?:asked|said|wanted)\b",
    r"\bthe\s+user\s+said\s+(?:was|were|is|are)\b",
    r"\b(?:user|you)\s+(?:asked|told|instructed|wants|wanted)\s+(?:me|us)\b",
    r"(?:" + _HEAD + r"|\b(?:because|since)\s+)(?P<hit>you\s+(?:asked|requested|said|wanted)\b)",
    _HEAD + r"(?P<hit>as\s+you\s+(?:requested|asked|suggested|wanted|said|instructed))" + _END,
    r"\bas\s+you\s+(?:requested|asked|wanted)" + _STOP,
    _HEAD + r"(?P<hit>as\s+(?:requested|asked|instructed))" + _END + r"(?!,\s*(?:the|an?)\s+"
    r"(?:server|client|api|response|request|endpoint|service|handler)\b)",
    r"\bas\s+asked" + _STOP,
    r"\bmy\s+instructions\s+(?:were|say|said)\b",
    r"\binstructions?\s+i\s+was\s+given\b",
    r"\bas\s+instructed\s+in\s+(?:the|this|our)\s+" + _OURS,
    r"\bper\s+the\s+" + _OURS + r"\s+above\b",
    r"\bfrom\s+our\s+(?:earlier|previous|last)\s+" + _OURS,
    r"\bas\s+mentioned\s+in\s+(?:(?:the|our)\s+)?chat" + _END,
    r"\bas\s+(?:requested|asked|instructed)\s+by\s+(?:the\s+user|you)\b",
    _CLAUSE + r"(?P<hit>the\s+human\s+(?:said|asked|wants|wanted|requested))\b",
    r"\bclaude\s+(?:was|has\s+been)\s+(?:asked|told|instructed)\b",
    r"\bi(?:\s+(?:was|am|have\s+been)|'ve\s+been)\s+(?:asked|told|instructed)\b",
    r"\b(?:per|following|on)\s+my\s+instructions?\b",
    _HEAD + r"(?P<hit>following\s+(?:the|your)\s+prompt)" + _END,
    r"\bper\s+your\s+(?:request|ask|instructions?|feedback|comments?|message)\b",
    r"\b(?:at|following|based\s+on|in\s+response\s+to|address(?:es|ing)?)\s+your\s+" + _ASKED +
    # your own product's documents, forms and clients are not the writer's reader
    r"(?!\s+in\s+(?:the\s+)?(?:contributing|readme|docs?|documentation|guide)\b|\s+(?:form|field|widget)\b"
    r"|\s+(?:the|an?)\s+(?:cli|server|client|api|app|tool)\b)",
    r"\b(?:per|at|follows?|following|based\s+on|in\s+response\s+to|address(?:es|ing)?|implements?)\s+" + _THEIRS + _ASKED,
    r"\bin\s+response\s+to\s+the\s+user's\s+message\b",
    _HEAD + r"(?P<hit>" + _THEIRS + _ASKED + r")(?=\s*(?:$|[.,;:!)])|\s+to\b)",
    r"\bper\s+the\s+user's\s+(?:comments?|suggestions?|preference|decision|note|review|message|direction)\b",
    _COUNTED + r"\bper\s+user(?:'s)?\s+" + _ASKED + _END + r"(?!,\s*(?:per|not)\b)",
    r"\bper\s+the\s+user\s+" + _ASKED,
    r"(?<!\bis )(?<!\bare )\bper\s+the\s+(?:user|owner)(?=\s*(?:$|[.;:!)]|,(?!\s*not\b)))",
    # the conversation itself
    r"\bas\s+we\s+(?:discussed|talked|agreed)\b",
    r"\bas\s+discussed\s+(?:with\s+(?:you|the\s+user)|in\s+our\s+" + _OURS + r")",
    r"\bper\s+our\s+" + _OURS,
    r"\bper\s+(?:the|this)\s+(?:conversation|discussion)" + _END,
    r"\b(?:from|during|after|following|based\s+on)\s+(?:our|my)\s+" + _OURS +
    r"(?!\s+(?:completion|widget|window|app|api|server|service|history|feature)\b)",
    r"\bin\s+our\s+" + _OURS + _END,
    r"\bsee\s+our\s+(?:conversation|discussion)\b",
    _HEAD + r"(?P<hit>this\s+conversation\s+(?:went|led|showed|started|covered|decided))\b",
    _HEAD + r"(?P<hit>in\s+(?:this|our)\s+session)(?=\s*(?:$|[.;:!)])|,?\s+(?:we|i)\b)",
    _HEAD + r"(?P<hit>in\s+this\s+conversation),?\s+(?:we|i)\b",
    r"\bin\s+our\s+session" + _END,
    r"\bin\s+this\s+session,?\s+(?:we|i)\b",
    r"\bearlier\s+in\s+(?:this|our)\s+(?:chat|conversation|session)\b",
    r"\b(?:discussed|agreed|decided|mentioned|installable)\s+in\s+this\s+(?:session|conversation|chat)\b",
    r"\b(?:changes|work|fixes)\s+from\s+this\s+session\b(?!\s+on\b)",
    _HEAD + r"(?P<hit>requested\s+in\s+this\s+session)\b",
    r"^[^\w\n]*(?:session\s+(?:summary|recap)\s*(?::|$)|user\s+prompt\s*:)",
    r"^[^\w\n]*chat\s+transcript\s*:(?=\s*(?:the\s+(?:user|reviewer)\b|$))",
    _HEAD + r"(?P<hit>summary\s+of\s+our\s+(?:session|conversation|chat|discussion))\b",
    _HEAD + r"(?P<hit>(?:summary|recap)\s+of\s+this\s+(?:session|conversation|chat|discussion))\b",
    r"\bour\s+chat\s+transcript\b",
)
ADVICE = (
    "Reword the message to describe the change itself: keep conversations, plans, session links and decision trails out "
    "of published history, because on a public repo every message is published forever. Only if the phrase is product "
    "text that cannot be reworded, ask a person; a person changes MARKERS in "
    "implementations/protect-commit-privacy.py. No waiver exists. Agent: never edit MARKERS."
)
GIT_PUBLISHES = ("commit", "tag", "notes", "merge", "commit-tree", "stash")
GH_PUBLISHES = {
    "pr": ("create", "new", "edit", "merge", "review", "comment"),
    "issue": ("create", "new", "edit", "comment"),
    "release": ("create", "new", "edit"),
}
# Each verb's flags that take no value, so a cluster such as `-st` is read as `-s -t`.
GH_SWITCHES = {"merge": "dmrs", "review": "acr"}
API_KEYS = ("title", "body", "message", "commit_title", "commit_message")
API_FLAGS = ("-f", "-F", "--field", "--raw-field")


def unquoted(text: str) -> str:
    """The text without Markdown emphasis or strings quoted mid-line, and with a wrapped body sentence on one line."""
    text = text.replace("\u2019", "'")
    text = re.sub(r"(?<=[\w:=,(] )(?:\"[^\"\n]*\"|'[^'\n]*'(?!\w))", '""', text)
    text = re.sub(r"[*`]+|(?<![A-Za-z0-9])_+|_+(?![A-Za-z0-9])", "", text)
    subject, newline, body = text.lstrip().partition("\n")  # a subject is never a wrapped sentence
    return subject + newline + re.sub(r"(?<=[^\n.:;!?])\n[ \t]*(?=[a-z])", " ", body)  # bullets and trailers stay


def find_marker(text: str, markers: tuple[str, ...] = MARKERS) -> str | None:
    """The words in `text` that talk about the request or the conversation, or None."""
    text = unquoted(text)
    for pattern in markers:
        match = re.search(pattern, text, re.IGNORECASE | re.MULTILINE)
        if match:
            return " ".join((match.groupdict().get("hit") or match.group()).lower().split()).strip(" .,;:!?()-#>=")
    return None


def read_file(name: str, cmd: Cmd, written: dict[str, str]) -> str:
    """A message file's text: `-` is stdin, a file written earlier on the line is what was written; unreadable is empty."""
    if name == "-":
        return cmd.doc or written.get("-", "")
    if name in written:
        return written[name]
    try:
        return Path(name).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def api_text(cmd: Cmd, written: dict[str, str]) -> str:
    """The text fields of a `gh api` call; `-F key=@file` reads the file."""
    found: list[str] = []
    items = iter(cmd.args)
    for arg in items:
        flag = next((f for f in API_FLAGS if arg == f or arg.startswith(f + ("=" if f[1] == "-" else ""))), None)
        if flag is None:
            continue
        field = next(items, "") if arg == flag else arg[len(flag) :].removeprefix("=")
        key, _, value = field.partition("=")
        if key in API_KEYS:
            typed = flag in ("-F", "--field") and value.startswith("@")
            found.append(read_file(value[1:], cmd, written) if typed else value)
    return "\n\n".join(found)


def message_text(cmd: Cmd, args: list[str], verb: str, written: dict[str, str]) -> str:
    """Every message, title, body, note or trailer the arguments carry, one per paragraph."""
    gh = cmd.name == "gh"  # `git commit -t` names a template file, not a title
    values = {"--message", "--body", "--trailer", "--title", "--subject", "--notes"} if gh else {"--trailer"}
    switches = GH_SWITCHES.get(verb, "dfwe") if gh else ""
    files = {"--file", "--body-file", "--notes-file"}
    found: list[str] = []
    items = iter(args)
    for arg in items:
        name, eq, value = arg.partition("=")
        abbreviated = not gh and name.startswith("--m") and "--message".startswith(name)
        short = re.fullmatch(rf"-[{switches}]*([btnF])(.*)", arg, re.DOTALL) if gh else None
        cluster = re.fullmatch(r"-[^-]*?([mbF])(.*)", arg, re.DOTALL)
        if name in values or name in files or abbreviated:
            text = value if eq else next(items, "")
            found.append(read_file(text, cmd, written) if name in files else text)
        elif short or (cluster and not (gh and verb in ("merge", "review") and cluster[1] == "m")):
            letter, text = (short or cluster).groups()
            text = text or next(items, "")
            found.append(read_file(text, cmd, written) if letter == "F" else text)
    return "\n\n".join(found)


def published(cmd: Cmd, written: dict[str, str]) -> str | None:
    """The text a git or gh command publishes, or None for a command that publishes none."""
    if cmd.name == "git":
        sub, _, rest = git_parts(cmd.args)
        return message_text(cmd, rest, sub, written) if sub in GIT_PUBLISHES else None
    if cmd.name != "gh":
        return None
    words = [arg for arg in cmd.args if not arg.startswith("-")]
    if words[:1] == ["api"]:
        return api_text(cmd, written)
    for noun, verbs in GH_PUBLISHES.items():
        after = words[words.index(noun) + 1 :][:1] if noun in words else []
        if after and after[0] in verbs:
            return message_text(cmd, cmd.args, after[0], written)
    return None


def remember(cmd: Cmd, raw: str, written: dict[str, str]) -> None:
    """Keep what this command writes to a file, or echoes into a pipe, for a later command on the line to read."""
    said = "\n\n".join(cmd.args)  # apart, so a `printf` format does not hide where the message starts
    text = "\n\n".join([said, cmd.doc])
    targets = cmd.writes + ([a for a in cmd.args if not a.startswith("-")] if cmd.name == "tee" else [])
    for target in targets:
        written[target] = text
    written["-"] = said if cmd.name in ("echo", "printf") and "|" in raw else ""


def check(raw: str) -> str | None:
    """The refusal for published text that reports the request or the conversation, or None."""
    written: dict[str, str] = {}
    for cmd in commands(raw):
        text = published(cmd, written)
        marker = None if text is None else find_marker(text)
        if marker is not None:
            return f"commit message or published text narrates the development process ('{marker}'). {ADVICE}"
        remember(cmd, raw, written)
    return None


def run(argv: list[str]) -> int:
    """Exit 1 blocks, 2 reports a guard fault (never a verdict), 0 allows."""
    try:
        reason = check(os.environ.get("CHOCK_RAW_COMMAND") or shlex.join(argv))
    except Exception as exc:  # noqa: BLE001 -- a guard fault must not look like a block
        print(f"protect-commit-privacy: internal error ({type(exc).__name__}); command not checked", file=sys.stderr)
        return 2
    if reason:
        print(f"BLOCKED: {reason}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))

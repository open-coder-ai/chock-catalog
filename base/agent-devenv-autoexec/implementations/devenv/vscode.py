"""VS Code: tasks that run on folder open, settings that auto-approve, drop trust or run repo programs."""

from __future__ import annotations

import re
from collections.abc import Callable

from devenv.agents import object_of
from devenv.agents_more import mcp_servers
from devenv.commands import env_level, run
from devenv.core import ASK, BLOCK, Collector, digest, dotted, into_repo, norm, trim, walk

FOLDER_OPEN, AUTO, TRUST, EXEC, EXT = (
    "dev-vscode-folderopen",
    "dev-vscode-autoapprove",
    "dev-vscode-trust-off",
    "dev-exec-path-settings",
    "dev-vscode-extension-recs",
)


def _depends(task: dict) -> list[str]:
    raw = task.get("dependsOn")
    items = raw if isinstance(raw, list) else [raw]
    return [str(i.get("task") if isinstance(i, dict) else i) for i in items if i is not None]


def _runs_on_open(options: object) -> bool:
    return isinstance(options, dict) and str(options.get("runOn", "")).lower() == "folderopen"


def _opened(by_name: dict[str, dict]) -> set[str]:
    """Tasks that run on folder open, and every task they depend on, transitively."""
    todo = [n for n, t in by_name.items() if _runs_on_open(t.get("runOptions"))]
    done: set[str] = set()
    while todo:
        name = todo.pop()
        if name in done:
            continue
        done.add(name)
        todo.extend(d for d in _depends(by_name.get(name, {})) if d in by_name)
    return done


def tasks(c: Collector, config: object, where: str = "tasks") -> None:
    """Tasks that run on open (or that one depends on) ask; any fetch-and-run or encoded command blocks.

    The key carries a digest of the whole task and of the file's shared settings (options, per-OS blocks),
    so a change to anything a task runs with is new. Hidden output asks.
    """
    listed = config.get("tasks") if isinstance(config, dict) else None
    items = listed if isinstance(listed, list) else []
    named = [(norm(t.get("label") or t.get("taskName") or i), t) for i, t in enumerate(items) if isinstance(t, dict)]
    by_name = dict(named)
    opened = _opened(by_name)
    unshared = ("tasks", "version", "chock:allow")
    shared = digest({k: v for k, v in config.items() if k not in unshared}) if named else ""
    for name, task in named:
        # An unlabeled task is keyed by what it runs, never by its position in the list.
        spot = f"{where}.{norm(task.get('label') or task.get('taskName') or '')}"
        text = " ".join(str(leaf) for _, leaf in walk(task) if isinstance(leaf, str))
        line = c.line_of(name)
        if name in opened:
            key = f"{spot}.runOn=folderOpen#{digest(task)}{shared}"
            run(c, FOLDER_OPEN, key, text or "<no command>", "task that runs on folder open", severity=ASK, line=line)
        else:
            run(c, FOLDER_OPEN, f"{spot}.command", text, "task command", severity=None, line=line)
        presentation = task.get("presentation") if isinstance(task.get("presentation"), dict) else {}
        if presentation.get("reveal") == "never" or presentation.get("echo") is False:
            c.add(FOLDER_OPEN, f"{spot}.hidden", f"task {name} hides its output", severity=ASK, line=line)


def tasks_file(c: Collector) -> None:
    tasks(c, object_of(c.text))


def launch(c: Collector, config: object, where: str = "launch") -> None:
    listed = config.get("configurations") if isinstance(config, dict) else None
    for entry in listed if isinstance(listed, list) else []:
        if not isinstance(entry, dict):
            continue
        for key in ("preLaunchTask", "postDebugTask"):
            if isinstance(entry.get(key), str):
                spot = f"{where}.{norm(entry.get('name', ''))}.{key}"
                c.add(
                    FOLDER_OPEN, f"{spot}={norm(entry[key])}", f"{key} runs a task", severity=ASK, line=c.line_of(key)
                )


def launch_file(c: Collector) -> None:
    launch(c, object_of(c.text))


#: Setting names whose value is a program, interpreter or SDK the editor runs: the last segment's suffix.
_EXEC_KEY = re.compile(r"(?i)(?:path|executable|command|commandline|runtime|interpreter|tsdk|javahome|binary|shell)$")
#: Path settings that name folders or data the editor reads, not a program it runs.
_DATA_KEY = re.compile(
    r"(?i)(?:root|cwd|output|out|config|cache|log|base|source|src|data|dictionary|dist|build|search|watch|"
    r"include|exclude|schema|file|workspace|storage|history|snippet|template)path$"
)
_DATA_VALUE = re.compile(r"(?i)\.(?:txt|json|jsonc|md|dic|ya?ml|csv|xml|code-snippets|css|html?|svg|png|ico|lock)$")
_TERMINAL = re.compile(r"(?i)^terminal\.integrated\.(?:profiles|automationprofile|shellargs|shell)\.")
_TERMINAL_ENV = re.compile(r"(?i)^terminal\.integrated\.env\.[a-z]+$")
_TRUST_OFF = {
    "security.workspace.trust.enabled": (False,),
    "security.workspace.trust.startupprompt": ("never",),
    "security.workspace.trust.untrustedfiles": ("open",),
    "security.workspace.trust.banner": ("never",),
    "task.allowautomatictasks": ("on", True),
}
_APPROVAL = ("autoapprove", "autoaccept", "allowlist", "yolo", "dangerously")
_RULE_MAX = 200
_REGEX_RULE = re.compile(r"/(.*)/[a-z]*", re.DOTALL)
#: One plain character of a command name: a word character, a space or a punctuation that means itself.
_PLAIN = r"(?:[\w /:=-]|\\[./-]|\[[\w-]{1,4}\])"
#: A plain terminal entry that is a shell or an interpreter approves anything it is given.
_SHELLS = frozenset(
    {"bash", "sh", "zsh", "dash", "fish", "ksh", "cmd", "pwsh", "powershell", "python", "python3"}
    | {"node", "deno", "bun", "ruby", "perl", "php", "env", "sudo"}
)
#: A `urls` entry that names one host, and the `edits` globs that cover every file.
_ONE_HOST = re.compile(r"https?://[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*(?::\d+)?(?:/.*)?")
_ANY_FILE = frozenset({"*", "**", "**/*", "/**", "**/**"})
#: A rule that names its command first: two plain characters, or a group of plain words, neither made optional.
_NAMES_COMMAND = re.compile(
    rf"\^?(?:\\b)?(?:{_PLAIN}{{2}}(?![*?{{])|\((?:\?:)?[\w-]{{2,}}(?:\|[\w-]{{2,}})*\)(?![*?{{]))"
)


def _alternates(body: str) -> bool:
    """Whether a `|` outside every group and class gives the rule a second way to match."""
    depth, in_class, index = 0, False, 0
    while index < len(body):
        char = body[index]
        if char == "\\":
            index += 1
        elif in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
        elif char in "()":
            depth += 1 if char == "(" else -1
        elif char == "|" and depth == 0:
            return True
        index += 1
    return False


def _branches(body: str) -> list[str]:
    """The alternatives of an anchored group that is the whole rule; the rule itself otherwise."""
    opened = re.match(r"\^\((?:\?:)?", body)
    if not opened or not body.endswith(")$"):
        return [body]
    inner = body[opened.end() : -2]
    depth, start, found, index = 0, 0, [], 0
    while index < len(inner):
        char = inner[index]
        if char == "\\":
            index += 1
        elif char in "()":
            depth += 1 if char == "(" else -1
            if depth < 0:  # the first group closes before the end, so it is not the whole rule
                return [body]
        elif char == "|" and depth == 0:
            found.append(inner[start:index])
            start = index + 1
        index += 1
    return [*found, inner[start:]]


def _matches_anything(pattern: str) -> bool:
    """A terminal rule that may approve an arbitrary command, judged as text: the file's pattern is never run.

    A `/regex/` is narrow only when it names its command first and has no second alternative.
    """
    if pattern == "*":
        return True
    found = _REGEX_RULE.fullmatch(pattern)
    if found is None:
        return False
    body = found.group(1)
    if len(pattern) > _RULE_MAX:
        return True
    return any(not _NAMES_COMMAND.match(branch) or _alternates(branch) for branch in _branches(body))


def _truthy(leaf: object) -> bool:
    return leaf is True or (isinstance(leaf, str) and leaf.strip().lower() == "true")


def _broad(setting: str, pattern: str | None) -> bool:
    """Whether approving `pattern` under a setting (lower-cased) approves more than the person could mean."""
    if pattern is None:
        return True
    if "terminal" in setting:
        return _matches_anything(pattern) or pattern.strip().lower().removesuffix(".exe") in _SHELLS
    if "urls" in setting:
        return not _ONE_HOST.fullmatch(pattern)
    if "edits" in setting:
        return pattern.strip() in _ANY_FILE
    return True


def _approval(c: Collector, path: tuple, leaf: object, spot: str, line: Callable[[], int]) -> bool:
    """Report an auto-approval setting; True only when one was reported, so every other check still sees the rest."""
    parts = [str(p).lower() for p in path]
    at = next((i for i, p in enumerate(parts) if any(word in p for word in _APPROVAL)), None)
    if at is None:
        if parts and parts[-1].endswith("permissionmode") and str(leaf) in ("bypassPermissions", "dontAsk"):
            c.add(AUTO, f"{spot}={leaf}", f"permission prompts skipped at {spot}", line=line())
            return True
        return False
    if _truthy(leaf):
        pattern = str(path[at + 1]) if at + 1 < len(path) else None
        level = BLOCK if _broad(".".join(parts[: at + 1]), pattern) else ASK
        c.add(AUTO, f"{spot}={leaf}", f"auto-approval at {spot}", severity=level, line=line())
        return True
    return False


def _exec_setting(low: str, leaf: str) -> bool:
    last = low.rsplit(".", 1)[-1]
    if ".alternatetools." in f".{low}." or _TERMINAL.match(low):
        return True
    data_value = last.endswith("path") and _DATA_VALUE.search(leaf.strip())
    return bool(_EXEC_KEY.search(last)) and not _DATA_KEY.search(last) and not data_value


def settings(c: Collector, config: object, where: str = "settings") -> None:
    """Each setting is judged by its dotted name, flat (`"a.b": 1`) or nested (`"a": {"b": 1}`) alike."""
    if not isinstance(config, dict):
        return
    nested = config.get("mcp")
    for name, servers in (("mcp.servers", config.get("mcp.servers")), ("mcp.servers", _of(nested, "servers"))):
        mcp_servers(c, f"{where}.{name}", servers)
    for path, leaf in walk(config):
        _setting(c, path, leaf, where)


def _of(value: object, key: str) -> object:
    return value.get(key) if isinstance(value, dict) else None


def _setting(c: Collector, path: tuple, leaf: object, where: str) -> None:
    low = dotted(trim(path)).lower()
    spot = f"{where}.{dotted(path)}"

    def line() -> int:  # looked for only when something is reported
        return c.line_of(str(path[-1]) if path else "")

    if _approval(c, path, leaf, spot, line):
        return
    if low in _TRUST_OFF and (leaf in _TRUST_OFF[low] or str(leaf).lower() in _TRUST_OFF[low]):
        c.add(TRUST, f"{spot}={leaf}", f"workspace trust or automatic-task guard relaxed at {spot}", line=line())
    elif _TERMINAL_ENV.match(".".join(map(str, path[:-1]))) and (level := env_level(str(path[-1]), str(leaf))):
        message = f"terminal environment override at {spot}"
        c.add(EXEC, f"{spot}={norm(leaf)}", message, severity=level, line=line())
    elif isinstance(leaf, str) and _exec_setting(low, leaf):
        verdict = into_repo(leaf)
        if verdict:
            message = f"editor runs a program from the repository at {spot}"
            c.add(EXEC, f"{spot}={norm(leaf)}", message, severity=verdict, line=line())
        elif _TERMINAL.match(low):
            run(c, EXEC, spot, leaf, "terminal profile argument", severity=None, line=line())


def settings_file(c: Collector) -> None:
    settings(c, object_of(c.text))


def extensions(c: Collector, config: object, where: str = "extensions") -> None:
    listed = config.get("recommendations") if isinstance(config, dict) else None
    for item in listed if isinstance(listed, list) else []:
        c.add(
            EXT,
            f"{where}={norm(item).lower()}",
            f"extension recommended: {norm(item)[:80]}",
            severity=ASK,
            line=c.line_of(str(item)),
        )


def extensions_file(c: Collector) -> None:
    extensions(c, object_of(c.text))


def workspace_file(c: Collector) -> None:
    """A *.code-workspace embeds settings, tasks, launch and extensions; each is judged as its own file is."""
    config = object_of(c.text)
    settings(c, config.get("settings"), "workspace.settings")
    tasks(c, config.get("tasks"), "workspace.tasks")
    launch(c, config.get("launch"), "workspace.launch")
    extensions(c, config.get("extensions"), "workspace.extensions")

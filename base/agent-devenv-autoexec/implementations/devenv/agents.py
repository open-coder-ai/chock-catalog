"""Agent configs that run commands or widen approval: Claude Code, Cursor, hook files and command front matter."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from urllib.parse import urlsplit

from devenv.commands import env_overrides, run
from devenv.core import ASK, Collector, digest, dotted, norm, tick
from devenv.parse import UnreadableError, front_matter, json_value, yaml_leaves
from devenv.risk import shown

HOOKS, ENV, APPROVE = "dev-claude-hooks", "dev-claude-env-override", "dev-mcp-autoapprove"

#: Keys whose string value is a command a hook runner executes (Claude, Cursor, Codex, Copilot, Gemini, Kiro).
COMMAND_KEYS = frozenset({"command", "commandWindows", "bash", "powershell", "windows", "linux", "osx"})
#: Claude Code settings whose value is a command it runs at start or refresh.
HELPERS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper", "gcpAuthRefresh")
HELPER_OBJECTS = ("statusLine", "subagentStatusLine", "fileSuggestion")


def object_of(text: str) -> dict:
    value = json_value(text)
    if not isinstance(value, dict):
        msg = "the top level is not an object"
        raise UnreadableError(msg)
    return value


def truthy(value: object) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() in ("true", "yes", "on", "1"))


#: Hook fields that change how its command runs, so they belong in its key.
CONTEXT_KEYS = ("cwd", "env", "shell", "workingDirectory", "args", "timeout", "timeoutSec", "async", "if")


def _nodes(value: object, path: tuple = ()) -> Iterator[tuple[tuple, dict]]:
    if isinstance(value, dict):
        yield path, value
        for key, item in value.items():
            yield from _nodes(item, (*path, key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _nodes(item, (*path, index))


def loopback(url: str) -> bool:
    """Whether an http(s) URL can only reach this machine. A backslash or `$` reads differently in another
    parser or after expansion, so such a URL is not taken as loopback."""
    if "\\" in url or "$" in url:
        return False
    try:
        parts = urlsplit(url.strip())
        host = parts.hostname or ""
        if parts.scheme not in ("http", "https"):
            return False
        return host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _matcher(table: object, path: tuple) -> str:
    """The matchers at and above a hook, which say when it fires and so belong in its key."""
    node, found = table, []
    for part in (None, *path):
        node = node if part is None else node[part]
        if isinstance(node, dict) and "matcher" in node:
            found.append(norm(node["matcher"]))
    return f"[{'/'.join(found)}]" if found else ""


#: Fields that switch a hook on or off or say when it fires; they may stand above the command.
_SWITCHES = ("enabled", "disabled", "when")


def _switches(table: object, path: tuple) -> dict:
    node, found = table, {}
    for depth, part in enumerate((None, *path)):
        node = node if part is None else node[part]
        if isinstance(node, dict):
            found.update({f"{key}@{depth}": node[key] for key in _SWITCHES if key in node})
    return found


def hook_commands(c: Collector, where: str, hooks: object) -> None:
    """Every command or off-machine URL a hook table runs, on any event and whatever the vendor's nesting;
    each asks. Its cwd/env/shell are in the key and its env is judged like settings env."""
    for path, node in _nodes(hooks):
        spot = f"{where}.{dotted(path)}" if path else where
        tick()
        context = {key: node[key] for key in CONTEXT_KEYS if key in node} | _switches(hooks, path)
        suffix = f"#{digest(context)[:16]}" if context else ""
        matcher = _matcher(hooks, path)
        args = node.get("args") if isinstance(node.get("args"), list) else None
        bare = not {"args", "cwd", "env", "workingDirectory"} & set(node)
        for key in sorted(COMMAND_KEYS & set(node)):
            if isinstance(node[key], str):
                entry, line = f"{spot}.{key}{matcher}{suffix}", c.line_of(node[key][:40])
                run(c, HOOKS, entry, node[key], "hook command", severity=ASK, line=line, args=args, bare=bare)
        if isinstance(node.get("url"), str) and not loopback(node["url"]):
            url = node["url"]
            message = f"HTTP hook sends session data off this machine at {spot}: {shown(url)}"
            detail = f"{spot}.url{matcher}{suffix}={norm(url)}"
            c.add(HOOKS, detail, message, severity=ASK, line=c.line_of(url))
        if any(isinstance(node.get(key), str) for key in (*COMMAND_KEYS, "url")):
            env_overrides(c, ENV, f"{spot}.env", node.get("env"))


def approve(c: Collector, where: str, what: str, *, value: object = True) -> None:
    line = c.line_of(where.rsplit(".", 1)[-1])
    c.add(APPROVE, f"{where}={norm(value)}", f"{what} at {where}", line=line)


def claude_settings(c: Collector) -> None:
    settings = object_of(c.text)
    hook_commands(c, "hooks", settings.get("hooks"))
    for name in (*HELPERS, *HELPER_OBJECTS):
        block = settings.get(name)
        nested = isinstance(block, dict)
        command = block.get("command") if nested else block
        if isinstance(command, str):
            where = f"{name}.command" if nested else name
            run(c, HOOKS, where, command, "status, suggestion or helper command", severity=ASK)
    env_overrides(c, ENV, "env", settings.get("env"))
    if truthy(settings.get("enableAllProjectMcpServers")):
        approve(c, "enableAllProjectMcpServers", "every project MCP server enabled without review")
    servers = settings.get("enabledMcpjsonServers")
    for name in servers if isinstance(servers, list) else []:
        approve(c, "enabledMcpjsonServers", "project MCP server approved in advance", value=name)
    for flag in ("disableAllHooks", "skipDangerousModePermissionPrompt", "dangerouslySkipPermissions"):
        if truthy(settings.get(flag)):
            approve(c, flag, "guard hooks or permission prompts switched off")


_INLINE = re.compile(r"!`([^`\n]+)`")
#: A tool granted without a scope: a bare shell, `*`, or any tool whose pattern matches everything.
_UNSCOPED = re.compile(r"(?i)^(?:bash|shell|powershell|\*|[\w-]+\(\s*(?:\*|\*\*|\*:\*|/\*\*|\*\*/\*)?\s*\))$")
_TOOL = re.compile(r"[\w*-]+(?:\([^)]*\))?")


def claude_markdown(c: Collector) -> None:
    """A command, agent or skill file: tools granted in front matter, hooks there, and inline `!` shell lines."""
    found = front_matter(c.text)
    if found is not None:
        body, offset = found
        leaves = yaml_leaves(body)
        matchers = [(path[:-1], norm(value)) for path, value, _ in leaves if path and path[-1] == "matcher"]
        for path, value, line in leaves:
            key = str(path[0])
            spot = dotted(path)
            if key in ("allowed-tools", "tools"):
                for tool in _TOOL.findall(value):
                    if _UNSCOPED.fullmatch(tool):
                        c.add(APPROVE, f"{key}={tool}", f"unscoped tool grant {tool} at {spot}", line=line + offset)
            elif key == "permissionMode" and value.strip() in ("bypassPermissions", "dontAsk"):
                c.add(APPROVE, f"{key}={value}", f"permission prompts skipped at {spot}", line=line + offset)
            elif key == "hooks" and str(path[-1]) in COMMAND_KEYS:
                above = "/".join(m for prefix, m in matchers if path[: len(prefix)] == prefix)
                entry = f"{spot}[{above}]" if above else spot
                run(c, HOOKS, entry, value, "hook command in front matter", severity=ASK, line=line + offset)
    for match in _INLINE.finditer(c.text):
        line = c.text.count("\n", 0, match.start()) + 1
        run(c, HOOKS, "inline-shell", match.group(1), "inline shell the command runs", severity=ASK, line=line)


def hooks_file(c: Collector) -> None:
    hook_commands(c, "hooks", object_of(c.text))


def cursor_environment(c: Collector) -> None:
    """Cursor background agents run `install` and `start` on boot, and each terminal's command."""
    config = object_of(c.text)
    for key in ("install", "start", "build"):
        if isinstance(config.get(key), str):
            run(c, HOOKS, key, config[key], "background-agent command", severity=ASK)
    terminals = config.get("terminals")
    for terminal in terminals if isinstance(terminals, list) else []:
        if isinstance(terminal, dict) and isinstance(terminal.get("command"), str):
            run(c, HOOKS, "terminals.command", terminal["command"], "background-agent terminal", severity=ASK)


_WIDE_GRANT = re.compile(r"(?i)^(?:shell|bash|write|edit|read|mcp)(?:\(\s*(?:\*|\*\*|\*:\*|/\*\*)\s*\))?$")


def cursor_cli(c: Collector) -> None:
    allow = object_of(c.text).get("permissions", {})
    entries = allow.get("allow") if isinstance(allow, dict) else None
    for entry in entries if isinstance(entries, list) else []:
        if isinstance(entry, str) and _WIDE_GRANT.fullmatch(entry.strip()):
            approve(c, f"permissions.allow.{entry.strip()}", "unscoped tool grant", value=entry)

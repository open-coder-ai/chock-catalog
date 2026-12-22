"""Agent configs that run commands or widen approval: Claude Code, Cursor, hook files and command front matter."""

from __future__ import annotations

import re
from collections.abc import Iterator

from devenv.commands import env_overrides, run
from devenv.core import ASK, Collector, digest, dotted, norm
from devenv.parse import UnreadableError, front_matter, json_value, yaml_leaves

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
CONTEXT_KEYS = ("cwd", "env", "shell", "workingDirectory", "args")


def _nodes(value: object, path: tuple = ()) -> Iterator[tuple[tuple, dict]]:
    if isinstance(value, dict):
        yield path, value
        for key, item in value.items():
            yield from _nodes(item, (*path, key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _nodes(item, (*path, index))


#: Hook events that fire with nobody pressing anything: the session, agent or workspace starting.
START_EVENTS = frozenset({"sessionstart", "session_start", "setup", "agentspawn", "workspaceopen", "folderopen"})


def at_start(path: tuple, table: object) -> bool:
    """Whether the hook at `path` runs on start. Its event is a `when.type`, `event` or `trigger` at or above
    it, else the first key above it; a shape naming none is read as running on start."""
    node, named = table, ""
    for part in (None, *path):
        node = node if part is None else node[part]
        if isinstance(node, dict):
            when = node.get("when")
            values = [when.get("type") if isinstance(when, dict) else None, node.get("event"), node.get("trigger")]
            named = next((v for v in values if isinstance(v, str)), named)
    event = named or next((p for p in path if isinstance(p, str) and p not in ("hooks", "then")), "")
    return not event or event.lower() in START_EVENTS


def hook_commands(c: Collector, where: str, hooks: object) -> None:
    """Every command or URL a hook table runs, whatever the vendor's nesting; one that runs on start asks,
    any other is reported only when it fetches and runs or is encoded. Its cwd/env/shell are in the key and
    its env is judged like settings env."""
    for path, node in _nodes(hooks):
        spot = f"{where}.{dotted(path)}" if path else where
        context = {key: node[key] for key in CONTEXT_KEYS if key in node}
        suffix = f"#{digest(context)}" if context else ""
        level = ASK if at_start(path, hooks) else None
        for key in sorted(COMMAND_KEYS & set(node)):
            if isinstance(node[key], str):
                entry, line = f"{spot}.{key}{suffix}", c.line_of(node[key][:40])
                run(c, HOOKS, entry, node[key], "hook command", severity=level, line=line)
        if level and isinstance(node.get("url"), str):
            url, message = norm(node["url"]), f"HTTP hook on start at {spot}"
            c.add(HOOKS, f"{spot}.url{suffix}={url}", message, severity=level, line=c.line_of(node["url"]), value=url)
        if any(isinstance(node.get(key), str) for key in (*COMMAND_KEYS, "url")):
            env_overrides(c, ENV, f"{spot}.env", node.get("env"))


def approve(c: Collector, where: str, what: str, *, value: object = True) -> None:
    line = c.line_of(where.rsplit(".", 1)[-1])
    c.add(APPROVE, f"{where}={norm(value)}", f"{what} at {where}", line=line, value=norm(value))


def claude_settings(c: Collector) -> None:
    settings = object_of(c.text)
    hook_commands(c, "hooks", settings.get("hooks"))
    for name in HELPERS:
        if isinstance(settings.get(name), str):
            run(c, HOOKS, name, settings[name], "credential or telemetry helper command", severity=ASK)
    for name in HELPER_OBJECTS:
        block = settings.get(name)
        if isinstance(block, dict) and isinstance(block.get("command"), str):
            run(c, HOOKS, f"{name}.command", block["command"], "status or suggestion command", severity=None)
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
        for path, value, line in yaml_leaves(body):
            key = str(path[0])
            spot = dotted(path)
            if key in ("allowed-tools", "tools"):
                for tool in _TOOL.findall(value):
                    if _UNSCOPED.fullmatch(tool):
                        c.add(APPROVE, f"{key}={tool}", f"unscoped tool grant {tool} at {spot}", line=line + offset)
            elif key == "permissionMode" and value.strip() in ("bypassPermissions", "dontAsk"):
                c.add(APPROVE, f"{key}={value}", f"permission prompts skipped at {spot}", line=line + offset)
            elif key == "hooks" and str(path[-1]) in COMMAND_KEYS:
                run(c, HOOKS, spot, value, "hook command in front matter", severity=None, line=line + offset)
    for match in _INLINE.finditer(c.text):
        line = c.text.count("\n", 0, match.start()) + 1
        run(c, HOOKS, "inline-shell", match.group(1), "inline shell the command runs", severity=None, line=line)


def hooks_file(c: Collector) -> None:
    hook_commands(c, "hooks", object_of(c.text))


def cursor_environment(c: Collector) -> None:
    """Cursor background agents run `install` and `start` on boot, and each terminal's command."""
    config = object_of(c.text)
    for key in ("install", "start", "build"):
        if isinstance(config.get(key), str):
            run(c, HOOKS, key, config[key], "background-agent command", severity=ASK)
    terminals = config.get("terminals")
    for index, terminal in enumerate(terminals if isinstance(terminals, list) else []):
        if isinstance(terminal, dict) and isinstance(terminal.get("command"), str):
            entry = f"terminals.{index}.command"
            run(c, HOOKS, entry, terminal["command"], "background-agent terminal", severity=ASK)


_WIDE_GRANT = re.compile(r"(?i)^(?:shell|bash|write|edit|read|mcp)(?:\(\s*(?:\*|\*\*|\*:\*|/\*\*)\s*\))?$")


def cursor_cli(c: Collector) -> None:
    allow = object_of(c.text).get("permissions", {})
    entries = allow.get("allow") if isinstance(allow, dict) else None
    for entry in entries if isinstance(entries, list) else []:
        if isinstance(entry, str) and _WIDE_GRANT.fullmatch(entry.strip()):
            approve(c, f"permissions.allow.{entry.strip()}", "unscoped tool grant", value=entry)

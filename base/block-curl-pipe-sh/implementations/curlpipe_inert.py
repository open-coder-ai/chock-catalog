"""Whether a command is one Python here-document that can neither run a command nor write a file."""

# egress_inert.py in block-unapproved-egress is the same text; a test pins the two together.

import ast
import re

_SHAPE = re.compile(
    r"\s*(?:cd[ \t]+[\w./~-]+[ \t]*(?:&&|;|\n)\s*)?(?:[\w./-]*/)?(?:python|pypy)[\d.]*"
    r"(?:[ \t]+-[uBIEsSb]+)*(?:[ \t]+-)?[ \t]*<<[ \t]*(['\"])(\w+)\1[ \t]*\n(.*?)\n\2\n?",
    re.DOTALL,
)
_CODING = re.compile(r"\A(?:[^\n]*\n)?[ \t\f]*#[^\n]*coding[:=]")
#: What may be taken from each importable module; a module exposes others (pathlib.io), so anything unlisted is refused.
_MODULES = {
    name: frozenset(members.split())
    for name, members in {
        "__future__": "annotations",
        "collections": "Counter OrderedDict defaultdict deque namedtuple",
        "csv": "DictReader DictWriter reader writer",
        "datetime": "UTC date datetime time timedelta timezone",
        "difflib": "SequenceMatcher get_close_matches ndiff unified_diff",
        "hashlib": "blake2b md5 sha1 sha256 sha512",
        "itertools": "accumulate chain combinations count groupby islice permutations product repeat zip_longest",
        "json": "JSONDecodeError dump dumps load loads",
        "math": "ceil floor inf isclose log sqrt",
        "pathlib": "Path PurePath PurePosixPath",
        "re": "DOTALL I IGNORECASE M MULTILINE S compile escape findall finditer fullmatch match search split sub subn",
        "string": "Template ascii_letters ascii_lowercase ascii_uppercase digits punctuation",
        "sys": "argv exit maxsize platform stderr stdin stdout version version_info",
        "textwrap": "dedent fill indent shorten wrap",
        "time": "monotonic perf_counter sleep strftime time",
    }.items()
}
#: Builtins that run code or reach any attribute, and attributes that change a file or lead to another module.
_NAMES = frozenset(
    (
        *("breakpoint", "compile", "delattr", "eval", "exec", "getattr"),
        *("globals", "help", "locals", "setattr", "type", "vars"),
    )
)
_ATTRIBUTES = frozenset(
    (
        *("chmod", "copy_into", "hardlink_to", "lchmod", "link_to", "mkdir", "move", "move_into", "open", "os"),
        *("parser", "rename", "rmdir", "symlink_to", "touch", "unlink", "write_bytes", "write_text"),
    )
)
#: Attributes of generators, frames and tracebacks, which lead to the builtins.
_INTERNALS = ("_", "ag_", "co_", "cr_", "f_", "gi_", "tb_")
_MODES = frozenset("rbt")


def inert(command: str) -> bool:
    """True only for that one shape; anything unsure is False, so the caller keeps its stricter reading."""
    found = _SHAPE.fullmatch(command)
    if found is None:
        return False
    tag, body = found.group(2), found.group(3)
    if tag in body.split("\n") or "\r" in body or _CODING.match(body):
        return False
    try:
        nodes = list(ast.walk(ast.parse(body)))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    called = {id(node.func): node for node in nodes if isinstance(node, ast.Call)}
    taken = {id(node.value): node.attr for node in nodes if isinstance(node, ast.Attribute)}
    imports = [alias for node in nodes if isinstance(node, ast.Import) for alias in node.names]
    modules = {alias.asname or alias.name: alias.name for alias in imports}
    if any(name not in _MODULES for name in modules.values()):
        return False
    return all(_allowed(node, modules, called.get(id(node)), taken.get(id(node))) for node in nodes)


def _allowed(node: ast.AST, modules: dict[str, str], call: ast.Call | None, member: str | None) -> bool:
    """A module is only ever read through a listed member; `member` is the attribute taken from this node."""
    if isinstance(node, ast.Name) and node.id in modules:
        return member in _MODULES[modules[node.id]]
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in modules:
        return True
    return _harmless(node, call)


def _harmless(node: ast.AST, call: ast.Call | None) -> bool:
    """`call` is the call this node is the function of, if any."""
    if isinstance(node, ast.ImportFrom):
        return all(alias.name in _MODULES.get(node.module or "", ()) for alias in node.names)
    if isinstance(node, ast.Name):
        if node.id == "open":
            return call is not None and _reads_only(call)
        return node.id == "__name__" or not (node.id in _NAMES or node.id.startswith("_"))
    if isinstance(node, ast.Attribute):
        if node.attr in ("replace", "copy"):  # str.replace takes two or more, list.copy none; a Path's take one
            return call is not None and (len(call.args) > 1 if node.attr == "replace" else not call.args)
        return not (node.attr in _ATTRIBUTES or node.attr.startswith(_INTERNALS))
    return not isinstance(node, ast.Match)  # a class pattern reads attributes by keyword


def _reads_only(call: ast.Call) -> bool:
    """`open` with no mode, or a literal mode that only reads."""
    if any(isinstance(arg, ast.Starred) for arg in call.args) or any(k.arg in (None, "opener") for k in call.keywords):
        return False
    modes = call.args[1:2] + [k.value for k in call.keywords if k.arg == "mode"]
    return all(isinstance(m, ast.Constant) and isinstance(m.value, str) and set(m.value) <= _MODES for m in modes)

# Limits of agent-devenv-autoexec

A gate on what a change adds, not a security boundary. A person or a sandbox is the boundary.

## Asked about, not blocked

- A program given inline whose text does not fetch, decode or start another program.
- `docker run <image>`, `npx pkg@1`, `npm init` or `create`, `cargo install`, `nix run`, a download piped into `lua`, `Rscript` or a subshell, and a package-index name set in a VS Code task's `env` (a task that does not run on open may raise nothing).
- A terminal auto-approve rule that names its command first and has no second alternative. Any other `/regex/` rule blocks; no rule is run.
- A decode trick, a name built at run time, and clone-then-run.
- A package the repository's root `package.json` or lock file declares, run by `npx`, `bunx` or `npm exec` without a version. A workspace's own `package.json` is not read.
- An application's own endpoint or key name (`*_BASE_URL`, `*_ENDPOINT`, `*_API_KEY`) that is not one of the listed agent or tool names.
- An MCP server entry, unless its command and arguments are a loader or an unpinned runner.
- A line over 4,000 characters or a file over 1 MB: it is not read, so nothing in it is judged further.
- More than 5,000 entries in one value, or more than 8 seconds of reading for one change: the rest is one ask, "too much to read in time".
- chock's launcher line when the same change also writes a file the line names. A `chock sync` commit can raise this.

## Not judged

- Claude Code `enabledPlugins` together with `extraKnownMarketplaces`.
- Hooks of type `agent`.
- Codex `[[hooks.*]]` tables and `model_providers.*.auth.command`.
- `.cursor/worktrees.json`.
- Dev container `containerEnv` and `remoteEnv`.
- mise `[[watch_files]] run`, a tool's `postinstall`, and `[[env]]` tables.
- A pre-commit repository moved to a new commit, and `additional_dependencies` at a floating tag.
- Interpreted config and build code (`*.config.js`, `conftest.py`, `setup.py`, Gradle), notebooks and instruction files.
- A script edited without the config that runs it.

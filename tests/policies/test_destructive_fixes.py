"""block-destructive-commands: the assessment's fix list 5, run from the repository root and from a subfolder.

rtk-dangerous-actions-blocker ships the same table, so every case runs against both guards. A guard starts in the
folder the agent works in; nothing here depends on following a `cd`.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from policies import guardkit
from policies.scriptkit import git, init_repo, write

POLICIES = ("block-destructive-commands", "rtk-dangerous-actions-blocker")
GUARDS = {policy: guardkit.load_guard(policy) for policy in POLICIES}
OK, BLOCK, ASK = 0, 1, 3
FOLDERS = (".", "src")
COMMITTED = {
    ".gitignore": "build/\n*.log\n",
    "src/app.py": "app\n",
    "src/util.py": "util\n",
    "keep/a.txt": "a\n",
}


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """Untracked, modified, staged, ignored and clean files, at the root and under src/."""
    made = init_repo(tmp_path / "repo", COMMITTED)
    write(made, {"src/app.py": "changed\n", "src/util.py": "staged\n"})
    git(made, "add", "src/util.py")
    write(made, {"notes.txt": "n\n", "src/scratch.py": "s\n", "src/new/a.py": "a\n", "build/out.o": "o\n"})
    write(made, {"run.log": "l\n", "src/run.log": "l\n"})
    return made


def verdict(policy: str, command: str) -> int:
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("CHOCK_RAW_COMMAND", command)
        for name in ("CHOCK_TOOL", "CHOCK_ARGV_FALLBACK"):
            patch.delenv(name, raising=False)
        return GUARDS[policy].run(command.split())


def check(repo: Path, folder: str, command: str, want: int, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(repo / folder)
    for policy in POLICIES:
        assert verdict(policy, command) == want, (policy, folder, command)


DATA_ASKS = [
    "prisma migrate reset --force",
    "npx prisma migrate reset --force",
    "npx --yes prisma@5 migrate reset",
    "pnpm prisma db push --force-reset",
    "pnpm exec prisma db push --force-reset",
    "yarn prisma migrate reset --force",
    "bunx prisma db push --force-reset",
    "prisma db push --schema db/s.prisma --force-reset",
    "php artisan migrate:fresh",
    "php artisan migrate:fresh --seed --force",
    "php -d memory_limit=1G artisan db:wipe",
    "./artisan db:wipe --force",
    "./vendor/bin/sail artisan migrate:fresh",
    "rails db:drop",
    "bin/rails db:drop",
    "bundle exec rake db:drop:all",
    "python manage.py flush",
    "python3 manage.py flush --noinput",
    "./manage.py flush",
    "django-admin flush",
    "poetry run python manage.py flush",
    "uv run alembic downgrade base",
    "alembic downgrade base",
    "alembic -c db/alembic.ini downgrade base",
    "python -m alembic downgrade base",
    "cdk destroy --force",
    "npx cdk destroy MyStack --force",
    "wrangler d1 delete prod",
    "npx wrangler@latest d1 delete prod",
    "docker compose exec web true && rails db:drop",
    "docker exec web python manage.py flush",
    "cd api && npx prisma migrate reset --force",
    "bash -c 'php artisan migrate:fresh'",
]
DATA_PASSES = [
    "prisma migrate deploy",
    "prisma migrate dev",
    "prisma db push",
    "npx prisma migrate reset --help",
    "npx prisma generate",
    "php artisan migrate",
    "php artisan test",
    "rails db:migrate",
    "rake db:create",
    "python manage.py migrate",
    "python manage.py test",
    "python -m pytest -q",
    "python -c 'print(1)'",
    "alembic downgrade -1",
    "alembic upgrade head",
    "cdk diff",
    "cdk deploy --force",
    "wrangler d1 list",
    "wrangler deploy",
    "npm run db:drop",
    "npx",
    "python",
    "grep -rn 'migrate:fresh' docs",
    "git commit -m 'document prisma migrate reset --force'",
]
FILE_BLOCKS = [
    "git checkout -f main",
    "git checkout --force main",
    "git checkout -qf origin/main",
    "git checkout -f -b fresh origin/main",
    "git checkout -f",
    "format C: /q /y",
    "format.com d: /fs:ntfs /q",
    "cmd /c format C: /q /y",
    # the neighbours of the two exceptions stay refused
    "find . -delete",
    "find . -delete -name '*.pyc'",
    "find . -name '*.py' -delete",
    "find . -name '*' -delete",
    "find . -name '*.pyc' -o -name '*.py' -delete",
    "find . ! -name '*.pyc' -delete",
    "find . -name '*.pyc' -exec rm -rf . {} +",
    "find . -name '*.pyc' -exec rm",
    "find -L . -name '*.pyc' -delete",
    "find / -name '*.pyc' -delete",
    "find ~ -name '*.pyc' -delete",
    "find .. -name '*.pyc' -delete",
    "find $HOME -name .DS_Store -delete",
    "rm -rf /tmp/*",
    "rm -rf /tmp/work-*",
    "rm -rf /tmp/../etc",
    "rm -rf /tmp/a/../../home",
    "rm -rf /tmp/.",
    "rm -rf /tmp//",
    "rm -rf /tmp/$SUB",
    "rm -rf /tmp/{a,b}",
    "rm -rf /tmpfiles",
    "rm -rf /tmp/work /etc",
    "rm -rf /tmp/work /srv/data",
    "rm -rf /tmp/work/.git",
    "ln -s /home /tmp/h && rm -rf /tmp/h/user",
    "ln -s /home /tmp/h && rm -rf /tmp/h/",
    "mv link /tmp/h; rm -rf /tmp/h/user",
    "echo /etc | xargs rm -rf /tmp/list",
    "shred /etc/passwd",
    "truncate -s 0 ~/notes",
]
FILE_PASSES = [
    "find . -name '*.pyc' -delete",
    "find . -type f -name '*.pyc' -delete",
    "find ./src -name '*.pyo' -delete",
    "find . -name __pycache__ -type d -exec rm -rf {} +",
    "find . -maxdepth 3 -name .DS_Store -delete",
    "find . -name '*.pyc' -exec rm -f {} \\;",
    "find . -name '*.pyc' -print -delete",
    "rm -rf /tmp/work-123",
    "rm -rf /tmp/work-123/",
    "rm -rf /var/tmp/build-9",
    "rm -rf /tmp/work-123/out",
    "rm -rf /tmp/work-123 && mkdir -p /tmp/work-123",
    "rm -rf /tmp/work-123 build/",
    "git checkout -f -- src/app.py",
    "git checkout main",
    "git checkout -b topic",
    "npm run format",
    "format --help",
    "ruff format src",
]
# Run in the fixture repository: files git holds no copy of ask, the rest pass. `{up}` leads to the root.
UNHELD_ASKS = [
    "truncate -s 0 {up}notes.txt",
    "truncate --size=0 {up}src/app.py",
    "truncate -s0 {up}src/util.py",
    "shred -u {up}notes.txt",
    "shred -n 3 {up}src/scratch.py",
    "rsync -a --delete /etc/hostname/ {up}src/",
    "rsync -av --delete-after other/ {up}src/new",
    "Remove-Item -Recurse {up}notes.txt",
    "Remove-Item -Recurse -Force -Path {up}notes.txt",
    "Remove-Item -Recurse -LiteralPath:{up}notes.txt",
    "Remove-Item -Recurse -Force {up}src/new",
    "Remove-Item {up}keep/a.txt,{up}note*",
    "pwsh -Command 'Remove-Item {up}*.txt'",
    "ri {up}src/scratch.p?",
    "del {up}*.txt",
    "rmdir -Recurse {up}src/new",
    "rd /s /q {up}src/new",
]
UNHELD_PASSES = [
    "truncate -s 0 {up}run.log",
    "truncate -s 0 {up}keep/a.txt",
    "truncate -s 10M {up}fresh.bin",
    "truncate -r {up}notes.txt {up}run.log",
    "truncate --help",
    "truncate -s 0 $LOG",
    "shred {up}build/out.o",
    "rsync -a --delete {up}src/ {up}build/copy/",
    "rsync -a --delete {up}build/ deploy@example.com:/srv/app/",
    "rsync -an --delete other/ {up}src/",
    "rsync -a --delete --dry-run other/ {up}src/",
    "rsync -a other/ {up}src/",
    "Remove-Item {up}keep/a.txt",
    "Remove-Item -Recurse -Force {up}build",
    "Remove-Item -WhatIf {up}notes.txt",
    "Remove-Item {up}keep/a.txt -Exclude {up}notes.txt",
    "Remove-Item -Force: {up}keep/a.txt",
    "Remove-Item $target",
    "Remove-Item -Path",
    "rmdir {up}src/new",
    "rsync --delete",
]


@pytest.mark.parametrize("folder", FOLDERS)
@pytest.mark.parametrize("command", DATA_ASKS)
def test_a_database_or_stack_wipe_asks(repo, folder, command, monkeypatch) -> None:
    check(repo, folder, command, ASK, monkeypatch)


@pytest.mark.parametrize("folder", FOLDERS)
@pytest.mark.parametrize("command", DATA_PASSES)
def test_everyday_database_work_passes(repo, folder, command, monkeypatch) -> None:
    check(repo, folder, command, OK, monkeypatch)


@pytest.mark.parametrize("folder", FOLDERS)
@pytest.mark.parametrize("command", FILE_BLOCKS)
def test_the_refusals(repo, folder, command, monkeypatch) -> None:
    check(repo, folder, command, BLOCK, monkeypatch)


@pytest.mark.parametrize("folder", FOLDERS)
@pytest.mark.parametrize("command", FILE_PASSES)
def test_everyday_cleanup_passes(repo, folder, command, monkeypatch) -> None:
    check(repo, folder, command, OK, monkeypatch)


@pytest.mark.parametrize("folder", FOLDERS)
@pytest.mark.parametrize("command", UNHELD_ASKS)
def test_destroying_a_file_git_holds_no_copy_of_asks(repo, folder, command, monkeypatch) -> None:
    check(repo, folder, command.format(up="" if folder == "." else "../"), ASK, monkeypatch)


@pytest.mark.parametrize("folder", FOLDERS)
@pytest.mark.parametrize("command", UNHELD_PASSES)
def test_what_git_holds_or_ignores_passes(repo, folder, command, monkeypatch) -> None:
    check(repo, folder, command.format(up="" if folder == "." else "../"), OK, monkeypatch)


def test_outside_a_repository_nothing_is_asked(tmp_path, monkeypatch) -> None:
    write(tmp_path, {"notes.txt": "n\n"})
    check(tmp_path, ".", "truncate -s 0 notes.txt", OK, monkeypatch)


def test_a_git_that_cannot_run_leaves_the_verdict_as_it_was(repo, tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("PATH", str(tmp_path / "nothing"))
    check(repo, ".", "truncate -s 0 notes.txt", OK, monkeypatch)


@pytest.mark.parametrize("folder", FOLDERS)
def test_a_working_tree_under_tmp_is_not_scratch(repo, folder, monkeypatch) -> None:
    """The exception for /tmp never covers the folder the agent works in, what is inside it, or what holds it."""
    for target in (repo, repo / "src", repo / "keep", repo.parent):
        check(repo, folder, f"rm -rf {target.as_posix()}", BLOCK, monkeypatch)


def test_a_folder_outside_git_under_tmp_is_not_scratch_from_inside(tmp_path, monkeypatch) -> None:
    write(tmp_path, {"work/a": "a\n"})
    check(tmp_path, "work", f"rm -rf {tmp_path.as_posix()}/work/a", BLOCK, monkeypatch)


@pytest.mark.parametrize("name", ["away", "away/", "away/inner"])
def test_a_link_out_of_tmp_is_followed(tmp_path, name, monkeypatch) -> None:
    """A path through a link that leaves /tmp is not scratch; the link itself, without a slash, only unlinks."""
    (tmp_path / "away").symlink_to("/usr/share")
    write(tmp_path, {"here/a": "a\n"})
    want = OK if name == "away" else BLOCK
    check(tmp_path, "here", f"rm -rf {tmp_path.as_posix()}/{name}", want, monkeypatch)

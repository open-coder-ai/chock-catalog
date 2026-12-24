"""Lines from the independent review of block-destructive-commands 0.4.0, as test data."""

from __future__ import annotations

# 1. A scratch folder counts only when nothing ran before the removal.
FILLED_FIRST = [
    "mv ~/project /tmp/p && rm -rf /tmp/p",
    "mount --bind /home /tmp/p; rm -rf /tmp/p",
    "python3 link.py && rm -rf /tmp/p/q",
    "./setup.sh\nrm -rf /tmp/p",
    "while rm -rf /tmp/p; do mv ~/project /tmp/p; done",
    "for i in 1 2; do rm -rf /tmp/p; done",
    "yes | rm -rf /tmp/p",
    "sleep 1 & rm -rf /tmp/p",
    "rm -rf /tmp/p $(mv ~/project /tmp/p)",
    "rm -rf /tmp/p `mv ~/project /tmp/p`",
    "cd $(mv ~/project /tmp/p) && rm -rf /tmp/p",
    "bash -c 'mv ~/project /tmp/p; rm -rf /tmp/p'",
    "rm -rf /tmp/a; mv ~/project /tmp/a; rm -rf /tmp/a",
    "rm -rf /tmp/a; bash -c 'mv ~/project /tmp/b; rm -rf /tmp/b'",
    # A quote, a backslash or a comment in the leading `cd`/`set` can hide where that command really ends.
    "cd ';rm x;' \"$(ln -s /srv /tmp/zz-l)\"; rm -rf /tmp/zz-l/u",
    "set -- ';rm x;' \"$(ln -s /srv /tmp/zz-l)\"; rm -rf /tmp/zz-l/u",
    'cd \\;rm x|cd "$(ln -s /srv /tmp/zz-l)"; rm -rf /tmp/zz-l/u',
    'cd a #;rm x\ncd "$(ln -s /srv /tmp/zz-l)"; rm -rf /tmp/zz-l/u',
]
FIRST = [
    "rm -rf /tmp/p",
    "cd /srv && rm -rf /tmp/p",
    "set -euo pipefail; rm -rf /tmp/p",
    "set -e\ncd api\nrm -rf /tmp/p",
    "rm -rf /tmp/p 2>/dev/null",
    "rm -rf '/tmp/p' && python3 link.py",
    "rm -rf /tmp/p | cat",
    "rm -rf /tmp/p && echo $HOME",
]


def operands(count: int) -> list[str]:
    """3. `count` scratch folders for one rm."""
    return [f"/tmp/p{n}" for n in range(count)]  # noqa: S108 -- text the guard reads; nothing is created


# 4. PowerShell and cmd removals ask only when recursive or with a wildcard. `{up}` leads to the repository root.
ONE_FILE = [
    "del {up}notes.txt",
    "Remove-Item {up}notes.txt",
    "Remove-Item -Force -Path {up}notes.txt",
    "ri {up}src/scratch.py",
    "Remove-Item {up}keep/a.txt,{up}notes.txt",
]
MANY_FILES = [
    "del {up}*.txt",
    "Remove-Item {up}note?.txt",
    "Remove-Item -Recurse {up}src/new",
    "rd /s /q {up}src/new",
]

# 6. A line that names a test database, or only prints the SQL, passes.
TEST_DATABASE = [
    "RAILS_ENV=test rails db:drop",
    "rails db:drop RAILS_ENV=test",
    "php artisan migrate:fresh --env=testing",
    "APP_ENV=testing php artisan migrate:fresh",
    "NODE_ENV=test npx prisma migrate reset --force",
    "alembic downgrade base --sql",
]
NOT_A_TEST_DATABASE = [
    "RAILS_ENV=production rails db:drop",
    "RAILS_ENV=test true && rails db:drop",
    "php artisan migrate:fresh --env=production",
    "RAILS_ENV=test rails db:drop RAILS_ENV=production",
    "RAILS_ENV=test bin/rake db:drop RAILS_ENV=development",
    "php artisan migrate:fresh --env=testing --env=production",
    "php artisan migrate:fresh --env=testing --env production",
    "APP_ENV=production php artisan db:wipe --env=testing",
    "NODE_ENV=test npx cdk destroy ProdStack --force",
    "NODE_ENV=test npx wrangler d1 delete prod",
    "npx wrangler d1 delete prod --env=testing",
    "RAILS_ENV=test php artisan db:wipe",
    "APP_ENV=testing rails db:drop",
    "NODE_ENV=test python manage.py flush",
]

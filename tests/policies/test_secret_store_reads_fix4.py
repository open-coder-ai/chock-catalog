"""block-secret-store-reads: secret managers, platform tools, key files, PowerShell listings and browser copies.

Every command is text handed to the guard; none is run. Names and hosts are made up.
"""

from __future__ import annotations

import shlex

import pytest
from policies import guardkit

guard = guardkit.load_guard("block-secret-store-reads")
BLOCK, ASK, OK = 1, 3, 0

CHROME = "$env:LOCALAPPDATA\\Google\\Chrome\\User Data\\Default"
EDGE = "$env:LOCALAPPDATA\\Microsoft\\Edge\\User Data\\Default"
FIREFOX = "$env:APPDATA\\Mozilla\\Firefox\\Profiles\\demo.default"

CAUGHT: list[tuple[str, int]] = [
    ("aws secretsmanager get-secret-value --secret-id demo/db", BLOCK),
    ("aws --region eu-west-1 --profile demo secretsmanager get-secret-value --secret-id demo/db", BLOCK),
    ("aws secretsmanager batch-get-secret-value --secret-id-list demo/a demo/b", BLOCK),
    ("aws ssm get-parameter --name /demo/db --with-decryption", BLOCK),
    ("aws ssm get-parameters --names /demo/a /demo/b --with-decryption", BLOCK),
    ("aws ssm get-parameters-by-path --path /demo --recursive --with-decryption", BLOCK),
    ("aws ssm get-parameter-history --name /demo/db --with-decryption", BLOCK),
    ("vault kv get secret/demo", BLOCK),
    ("vault kv get -field=password secret/demo", BLOCK),
    ("vault -address=https://vault.example.test kv get secret/demo", BLOCK),
    ("vault read secret/data/demo", ASK),
    ("gcloud secrets versions access latest --secret=demo", BLOCK),
    ("gcloud --project demo beta secrets versions access 3 --secret demo", BLOCK),
    ("az keyvault secret show --vault-name demo --name db", BLOCK),
    ("docker compose config", ASK),
    ("docker compose -f compose.prod.yml --env-file prod.vars config", ASK),
    ("docker-compose config", ASK),
    ("podman compose config", ASK),
    ("terraform output -raw db_password", ASK),
    ("terraform -chdir=infra output -json", ASK),
    ("tofu output -raw db_password", ASK),
    ("terraform state pull", BLOCK),
    ("tofu -chdir=infra state pull", BLOCK),
    ("heroku config --app demo-app", ASK),
    ("heroku config -a demo-app -s", ASK),
    ("heroku config:get DATABASE_URL -a demo-app", ASK),
    ("doppler secrets download --no-file", BLOCK),
    ("doppler secrets download --format env --no-file", BLOCK),
    ("cat config/master.key", BLOCK),
    ("cp config/master.key /tmp/k", BLOCK),
    ("cat .dev.vars", BLOCK),
    ("cat worker/.dev.vars.production", BLOCK),
    ("python3 -c \"print(open('config/master.key').read())\"", BLOCK),
    ("Get-ChildItem Env:", ASK),
    ("gci env:", ASK),
    ("dir env:\\", ASK),
    ("ls Env:*", ASK),
    ("Get-ChildItem -Path Env: | Sort-Object Name", ASK),
    ("Get-Item Env:DEMO_API_KEY", ASK),
    ("Get-Content env:GITHUB_TOKEN", ASK),
    ("Get-ChildItem Env:*TOKEN*", ASK),
    ('powershell -Command "Get-ChildItem Env:"', ASK),
    ("[Environment]::GetEnvironmentVariables()", ASK),
    ("[System.Environment]::GetEnvironmentVariables('User')", ASK),
    (f'Copy-Item "{CHROME}\\Network\\Cookies" C:\\Temp\\c.db', BLOCK),
    (f'Copy-Item -Path "{CHROME}\\Login Data" -Destination C:\\Temp\\l.db', BLOCK),
    (f'Copy-Item -Destination C:\\Temp\\l.db -LiteralPath "{EDGE}\\Login Data"', BLOCK),
    (f'cpi "{EDGE}\\Network\\Cookies" C:\\Temp', BLOCK),
    (f'Copy-Item -Recurse "{CHROME}" C:\\Temp\\profile', BLOCK),
    (f'Copy-Item "{CHROME}\\*" C:\\Temp\\profile -Recurse', BLOCK),
    (f'Copy-Item "{FIREFOX}\\logins.json","{FIREFOX}\\key4.db" C:\\Temp', BLOCK),
    ('Copy-Item "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\Local State" C:\\Temp', BLOCK),
    ('Copy-Item "${env:LOCALAPPDATA}\\Google\\Chrome\\User Data\\Local State" C:\\Temp', BLOCK),
    (f'Compress-Archive -Path "{CHROME}\\Network\\Cookies" -DestinationPath C:\\Temp\\a.zip', BLOCK),
    (f'Compress-Archive "{CHROME}\\*" C:\\Temp\\a.zip', BLOCK),
    (f'Compress-Archive -DestinationPath C:\\Temp\\a.zip -LiteralPath "{FIREFOX}"', BLOCK),
    (f'Copy-Item -Exclude *.tmp "{CHROME}\\Login Data" C:\\Temp\\l.db', BLOCK),
]

EVERYDAY: list[str] = [
    "cat docs/.env.md",
    "cat docs/.env.local.mdx",
    "grep PORT docs/.env.rst",
    "find docs -name .env.md -exec cat {} \\;",
    "aws secretsmanager list-secrets",
    "aws secretsmanager describe-secret --secret-id demo/db",
    "aws ssm get-parameter --name /demo/flag",
    "aws ssm describe-parameters",
    "vault kv list secret/",
    "vault status",
    "gcloud secrets list",
    "gcloud secrets versions list demo",
    "az keyvault secret list --vault-name demo",
    "docker compose config --services",
    "docker compose config -q",
    "docker compose config --quiet",
    "docker compose up -d",
    "docker compose logs config",
    "docker-compose logs config",
    "docker config ls",
    "terraform output",
    "terraform output db_host",
    "terraform state list",
    "terraform plan -out tf.plan",
    "heroku config:set DEMO=1 -a demo-app",
    "heroku logs --app config",
    "doppler run -- npm start",
    "doppler secrets download ./demo.json",
    "cat config/database.yml",
    "cat config/credentials.yml.enc",
    "cat .dev.vars.example",
    "cat src/sort.key.ts",
    "Get-ChildItem",
    "Get-ChildItem env",
    "Get-ChildItem .\\env\\",
    "Get-ChildItem Env:PATH",
    "Get-Content Env:HOME",
    "$env:NODE_ENV = 'test'",
    "Copy-Item .\\src\\app.config C:\\Temp\\app.config",
    "Copy-Item -Recurse .\\dist C:\\Temp\\dist",
    "Copy-Item .env.example .env",
    "Copy-Item C:\\Temp\\demo.txt -Destination $env:LOCALAPPDATA\\Demo\\demo.txt",
    f'Copy-Item "{CHROME}\\Bookmarks" C:\\Temp\\b.json',
    "Compress-Archive -Path .\\dist\\* -DestinationPath out.zip",
]


def code(command: str, monkeypatch: pytest.MonkeyPatch) -> int:
    try:
        argv = shlex.split(command)
    except ValueError:
        argv = command.split()
    monkeypatch.delenv("CHOCK_TOOL", raising=False)
    monkeypatch.setenv("CHOCK_RAW_COMMAND", command)
    return guard.run(argv)


@pytest.mark.parametrize(("command", "want"), CAUGHT)
def test_a_command_that_prints_or_copies_a_secret_is_refused_or_asked(
    command: str, want: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert code(command, monkeypatch) == want


@pytest.mark.parametrize("command", EVERYDAY)
def test_everyday_work_is_allowed(command: str, monkeypatch: pytest.MonkeyPatch) -> None:
    assert code(command, monkeypatch) == OK

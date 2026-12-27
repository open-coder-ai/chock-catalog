"""scan-secrets 0.1.8: vendor shapes, the siblings' line and path shapes, sort.key."""

from __future__ import annotations

import re

import pytest
from policies import linearkit, scriptkit
from policies.linearkit import assert_linear

PARAMS = scriptkit.manifest("scan-secrets")["hook"]["gate"]["params"]
PATTERN = re.compile(PARAMS["content_pattern"])
PATH = re.compile(PARAMS["forbidden_path_regex"])


def body(n: int, unit: str = "Qz7w") -> str:
    """`n` characters of an obviously made-up value, built here so no line of this file holds a key shape."""
    return (unit * (n // len(unit) + 1))[:n]


HEX32 = body(32, "0f1e")
PW = body(10, "Qz7w!")
CAUGHT = {
    "groq": f'client = Groq("gsk_{body(52)}")',
    "xai": "key: xai-" + body(80),
    "tavily": "TAVILY=tvly-" + body(32),
    "tavily-dev": "tvly-dev-" + body(32),
    "replicate": "r8_" + body(37),
    "resend": "Resend('re_" + body(8) + "_" + body(24) + "')",
    "supabase-pat": "sbp_" + body(40, "0f1e"),
    "supabase-secret": "sb_secret_" + body(31),
    "stripe-webhook": "whsec_" + body(32),
    "langsmith": "lsv2_pt_" + HEX32 + "_" + body(10, "0f1e"),
    "tailscale": "tskey-auth-" + body(12) + "CNTRL-" + body(32),
    "nvidia": "nvapi-" + body(64),
    "firecrawl": "fc-" + HEX32,
    "bedrock": "ABSK" + body(128),
    "telegram": "bot = '123456789:AA" + body(33) + "'",
    "telegram-url": "https://api.telegram.org/bot123456789:AA" + body(33) + "/sendMessage",
    "discord": "https://discord.com/api/webhooks/" + body(19, "1234") + "/" + body(68),
    "slack-client": "xoxc-" + body(12, "1234") + "-" + body(20),
    "aws-context": "id = ACCA" + body(16, "Q7"),
    "npmrc-auth": "//registry.acme.io/:_auth=" + body(24),
    "netrc": f"machine api.acme.io login bot password {PW}",
    "docker-auth": '{"auths": {"r.acme.io": {"auth": "' + body(40) + '"}}}',
    "kube-key": "    client-key-data: " + body(120),
    "wordpress": f"define( 'DB_PASSWORD', '{PW}' );",
    "putty": "PuTTY-User-Key-File-3: ssh-ed25519",
    "openvpn": "-----BEGIN " + "OpenVPN Static key V1-----",
}
ORDINARY = {
    "prefixes-in-prose": "Groq keys start gsk_, xAI keys xai-, Replicate r8_, Resend re_ and Stripe whsec_.",
    "gsk-short": "gsk_live = settings.gsk_client",
    "regex-name": "re_compiled_patterns = re_cache_for_every_line_we_judge",
    "sb-identifier": "def sb_secret_rotation_is_scheduled_nightly():",
    "whsec-var": "whsec = os.environ['STRIPE_WHSEC']",
    "fc-class": '<div class="fc-event fc-daygrid-block-event">',
    "tskey-doc": "tailscale up --auth-key tskey-auth-<your-key>",
    "nvapi-var": "nvapi-handle = NvAPI_Initialize",
    "absk-inside": "digest = QUJDABSK" + body(40),
    "time-ratio": "ratio 12345678:AAB",
    "discord-docs": "https://discord.com/api/webhooks/{id}/{token}",
    "compose-ref": "      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}",
    "compose-file": "      POSTGRES_PASSWORD_FILE: /run/secrets/pg1",
    "compose-changeme": "      POSTGRES_PASSWORD: changeme12",
    "spring-ref": "spring.datasource.password=${DB_PASSWORD}",
    "yaml-type": "    password: string",
    "js-prop": "    password: newPass123",
    "py-test": '    password = "test123456"',
    "py-name": "    password = userInput2",
    "tf-var": "  password = var.db_password",
    "maven-ref": "<password>${env.MAVEN_PW}</password>",
    "maven-encrypted": "<password>{COQLCE6DU6GtcS5P=}</password>",
    "i18n-xml": "<password>Password</password>",
    "xml-setting": '<add key="TokenLifetime" value="3600" />',
    "npmrc-ref": "//registry.npmjs.org/:_authToken=${NPM_TOKEN}",
    "netrc-doc": "machine example.com login bot password <token>",
    "auth-name": '{"auth": "AuthenticationService"}',
    "auth-mode": '{"auth": "oauth2ClientCredentials"}',
    "page-token": '<add key="ContinuationToken" value="page00000002" />',
    "wp-sample": "define( 'AUTH_KEY', 'put your unique phrase here' );",
}
CAUGHT_PATHS = [
    "keys/AuthKey_QZ7.p8",
    "deploy/server.ppk",
    "store.jceks",
    "home/.ssh/id_ed25519",
    "id_rsa",
    "infra/terraform.tfstate",
    "infra/terraform.tfstate.backup",
    "profile/Default/Login Data",
    "profile/cookies.sqlite",
    "profile/key4.db",
    "i18n/messages.key",
    "deploy/server.key",
    "deploy/resort.key",
]
ORDINARY_PATHS = [
    "src/sort.key",
    "sort.key",
    "home/.ssh/id_rsa.pub",
    "src/cookies.py",
    "src/cookies",
    "docs/Cookies",
    "tests/fixtures/id_rsa",
    "testdata/terraform.tfstate",
    ".claude/settings.json",
    "config/settings.local.json",
    "carts/celeste.p8",
    "docs/key4.db.md",
]


@pytest.mark.parametrize("line", CAUGHT.values(), ids=CAUGHT)
def test_the_secret_is_refused(line: str) -> None:
    assert PATTERN.search(line)


@pytest.mark.parametrize("line", ORDINARY.values(), ids=ORDINARY)
def test_ordinary_content_is_allowed(line: str) -> None:
    assert not PATTERN.search(line)


@pytest.mark.parametrize("path", CAUGHT_PATHS)
def test_the_secret_file_is_refused_by_path(path: str) -> None:
    assert PATH.search(path)


@pytest.mark.parametrize("path", ORDINARY_PATHS)
def test_the_ordinary_path_is_allowed(path: str) -> None:
    assert not PATH.search(path)


HOSTILE = [
    "gsk_",
    "-gsk_",
    "nvapi-a",
    "tskey-auth-a",
    " sb_secret_a",
    "12345678:AA",
    " ABSK",
    "discord.com/api/webhooks/1",
    "A_PASSWORD=",
    "PASSWORD: a1",
    " password: ",
    ' password = "a1',
    "spring.a.password=",
    "<password>a1",
    "<apikey>",
    'key="password" value="',
    "key  ",
    "//a:_auth=",
    "machine a login ",
    '"auth": "',
    "define('DB_PASSWORD',",
    "client-key-data: ",
    "PuTTY-User-Key-File-",
]


@pytest.mark.parametrize("unit", [*HOSTILE, " ", "a", "1", "_", "-", "a1", "<", "="])
def test_a_hostile_line_is_judged_in_linear_time(unit: str) -> None:
    assert_linear(PATTERN, lambda n: body(n, unit))


@pytest.mark.parametrize("unit", ["a/", "tests/", ".tfstate", "/.env", "sort.key", "a"])
def test_a_hostile_path_is_judged_in_linear_time(unit: str) -> None:
    assert_linear(PATH, lambda n: body(n, unit))


QUADRATIC = re.compile(r"x[^y]*y")  # every `x` reads to the end of the text
LINEAR = re.compile(r"a[^y]{0,600}y")  # every `a` reads 600 characters at most


def planted(n: int) -> str:
    return body(n, "x" + "a" * 49)


class Thrice:
    """`LINEAR`, made slower by a constant factor of three."""

    def search(self, text: str) -> None:
        for _ in range(3):
            LINEAR.search(text)


def test_the_growth_check_refuses_a_quadratic_pattern() -> None:
    with pytest.raises(AssertionError, match="times as long"):
        assert_linear(QUADRATIC, planted)


@pytest.mark.parametrize("pattern", [LINEAR, Thrice()], ids=["as-it-is", "three-times-as-slow"])
def test_the_growth_check_passes_a_linear_pattern(pattern: re.Pattern[str] | Thrice) -> None:
    assert_linear(pattern, planted)


def test_the_ceiling_refuses_a_linear_pattern_that_is_too_slow(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(linearkit, "CEILING_S", 0.0)
    with pytest.raises(AssertionError, match="ceiling"):
        assert_linear(LINEAR, planted)

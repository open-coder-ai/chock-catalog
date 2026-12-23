"""scan-secrets 0.1.8, precision: stand-ins are no secret, and file names are refused only where they are certain."""

from __future__ import annotations

import pytest
from policies.test_scan_secrets_fix3 import BUDGET_S, PATH, PATTERN, body, cpu_seconds

HEX32 = body(32, "0f1e")
PW = body(10, "Qz7w!")
NPM = "//registry.npmjs.org/:_authToken="
NETRC = "machine api.acme.io login bot password "
WP = "define('DB_PASSWORD', '"


def repeated(char: str, n: int) -> str:
    return char * n


CAUGHT = {
    "npm-literal": NPM + body(24),
    "netrc-literal": NETRC + PW,
    "netrc-upper-mixed": NETRC + body(12, "Qz7W"),
    "wp-literal": WP + PW + "');",
    "gsk-mixed": "gsk_" + body(52),
    "xai-env": "XAI_API_KEY=xai-" + body(80),
    "fc-env": "FIRECRAWL_API_KEY=fc-" + HEX32,
    "fc-quoted": 'key: "fc-' + HEX32 + '"',
    "fc-sentence": "the key is fc-" + HEX32 + ".",
    "acca-digit": "id = ACCA" + body(16, "Q7"),
    "docker-padded": '"auth": "' + body(22) + '=="',
    "docker-long": '"auth": "' + body(40) + '"',
}
ORDINARY = {
    "npm-caps": NPM + "NPM_TOKEN",
    "npm-percent": NPM + "%NPM_TOKEN%",
    "npm-angle": NPM + "<your-token-here>",
    "npm-stars": NPM + repeated("*", 12),
    "npm-word": NPM + "changeme",
    "npm-replace": NPM + "replace_with_your_token",
    "netrc-caps": NETRC + "TOKEN123",
    "netrc-stock": NETRC + "password",
    "netrc-bracket": NETRC + "[redacted]",
    "netrc-x": NETRC + repeated("x", 12),
    "netrc-at": NETRC + "@@PASSWORD@@",
    "netrc-under": NETRC + "__PASSWORD__",
    "netrc-hash": NETRC + "#{password}",
    "wp-template": WP + "{{pw}}');",
    "wp-caps": WP + "DB_PASSWORD_HERE');",
    "wp-your": WP + "yourpasswordgoeshere');",
    "gsk-x": "gsk_" + repeated("x", 52),
    "xai-zero": "xai-" + repeated("0", 80),
    "tvly-x": "tvly-dev-" + repeated("x", 32),
    "resend-x": "re_" + repeated("x", 8) + "_" + repeated("x", 24),
    "r8-x": "r8_" + repeated("x", 37),
    "sbp-zero": "sbp_" + repeated("0", 40),
    "whsec-x": "whsec_" + repeated("x", 32),
    "lsv2-zero": "lsv2_pt_" + repeated("0", 32) + "_" + repeated("0", 10),
    "tskey-x": "tskey-auth-" + repeated("x", 12) + "-" + repeated("x", 32),
    "nvapi-x": "nvapi-" + repeated("x", 64),
    "fc-zero": "fc-" + repeated("0", 32),
    "absk-a": "ABSK" + repeated("A", 128),
    "xoxc-x": "xoxc-000-" + repeated("x", 20),
    "dna-primer": "primer = ACCA" + body(16, "GTAC"),
    "fc-png": "![logo](fc-" + HEX32 + ".png)",
    "fc-dir": "fc-" + HEX32 + "/index.html",
    "fc-path": "src=/assets/fc-" + HEX32,
    "xai-file": "xai-" + body(48) + ".json",
    "xai-dot": "styles.xai-" + body(48),
    "auth-unpadded": '"auth": "' + body(28) + '"',
    "xml-translated": "<password>Mot de passe 2FA</password>",
    "xml-element": "<password>" + PW + "</password>",
    "compose-short": "      POSTGRES_PASSWORD: " + PW,
    "tf-short": '  password = "' + PW + '"',
}
CAUGHT_PATHS = [
    "home/u/.config/chromium/Default/Cookies",
    "User Data/Default/Network/Cookies",
    "User Data/Profile 3/Login Data",
    "infra/prod.tfstate",
    "infra/prod.tfstate.backup",
    "infra/prod.tfstate.1700000000.backup",
    "profile/key4.db",
]
ORDINARY_PATHS = [
    "resources/views/Cookies",
    "app/Login Data",
    "state.tfstate.example",
    "docs-site/notes.tfstate.md",
    "profile/key3.db",
    ".claude/settings.local.json",
    *[
        f"{folder}/id_rsa"
        for folder in (
            "testing",
            "test_data",
            "test-data",
            "test-fixtures",
            "__mocks__",
            "mocks",
            "samples",
            "demo",
            "demos",
            "e2e",
        )
    ],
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


@pytest.mark.parametrize("unit", ["gsk_x", "-re_xxxxxxxx_", " fc-0", "//a:_authToken=A_", "password X_"])
def test_a_long_placeholder_is_judged_in_linear_time(unit: str) -> None:
    assert cpu_seconds(PATTERN, body(200_000, unit)) < BUDGET_S


@pytest.mark.parametrize("unit", [".tfstate", ".tfstate.", ".tfstate.1.", "/Default/Network", "Default/", ".ppk"])
def test_a_hostile_path_that_never_matches_is_judged_in_linear_time(unit: str) -> None:
    assert cpu_seconds(PATH, body(200_000, unit) + "/x") < BUDGET_S

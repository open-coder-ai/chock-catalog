"""block-unapproved-egress: outward `gh` writes ask (item 12); reads and inline-body creates stay allowed."""

from __future__ import annotations

from pathlib import Path

import pytest
from policies import guardkit

ASK, OK = 3, 0
guard = guardkit.load_guard("block-unapproved-egress")

ASKS = [
    "gh issue edit 5 --title x",
    "gh pr edit 5 --add-label bug",
    "gh issue close 5",
    "gh pr close 5 --comment done",
    "gh issue reopen 5",
    "gh pr reopen 5",
    "gh pr merge 5 --squash",
    "gh issue delete 5 --yes",
    "gh issue transfer 5 org/other",
    "gh issue lock 5",
    "gh issue unlock 5",
    "gh issue pin 5",
    "gh issue unpin 5",
    "gh release create v1 --notes x",
    "gh release edit v1 --draft=false",
    "gh release delete v1 --yes",
    "gh release delete-asset v1 f.zip",
    "gh api -X DELETE repos/o/r/issues/comments/1",
    "gh api --method DELETE repos/o/r/git/refs/heads/x",
    "gh api --method=delete repos/o/r/releases/1",
    "gh api -XDELETE repos/o/r/issues/comments/1",
    "gh api repos/o/r/issues/5 -f state=closed",
    "gh api repos/o/r/issues -F title=x",
    "gh api repos/o/r/issues --field title=x",
    "gh api repos/o/r/issues --raw-field title=x",
    "gh api repos/o/r/issues --field=title=x",
    "gh api graphql -f query='mutation{x}'",
    "gh api repos/o/r/issues -ftitle=x",
    "gh api -X POST repos/o/r/issues",
    "gh api -X PATCH repos/o/r/issues/5",
    "gh -R o/r issue close 5",
    "gh issue close 5 --repo o/r",
    "gh pr merge --repo o/r 5",
    "cd sub && gh pr close 5",
    "sh -c 'gh issue edit 5 --title x'",
    "env GH_TOKEN=x gh pr merge 5",
    "ls; gh issue close 5",
    "gh issue comment 5 --body-file notes.md",
    "gh api graphql -F query=@q.graphql",
    "gh api graphql --field query=@q.graphql",
    "gh api graphql --input q.json",
    'gh api graphql -f query="$(cat q.txt)"',
    "gh api graphql -f query='MUTATION { x }'",
    "gh api graphql -F owner=o",
    "gh api graphql -X DELETE",
    "gh api graphql --field=query=@q.graphql",
    "gh api graphql -Fquery=@q.graphql",
    "gh api graphql -f",
    "gh gist create .env",
    "gh release upload v1 f.zip",
]
OKS = [
    "gh issue view 5",
    "gh pr view 5 --comments",
    "gh issue list --state open",
    "gh pr list",
    "gh pr status",
    "gh issue status",
    "gh pr diff 5",
    "gh pr checks 5",
    "gh pr checkout 5",
    "gh pr create --title x --body y",
    "gh issue create --title x --body y",
    "gh pr comment 5 --body ok",
    "gh auth status",
    "gh repo view o/r",
    "gh release view v1",
    "gh release list",
    "gh api repos/o/r/issues",
    "gh api -X GET repos/o/r/issues",
    "gh api --method GET repos/o/r/issues",
    "gh api --method=GET search/issues -f q=x",
    "gh api -X GET search/issues -F q=x",
    "gh api repos/o/r/pulls --jq '.[].title'",
    "gh -R o/r issue view 5",
    "gh issue view 5 --repo o/r",
    "cd sub && gh pr view 5",
    "sh -c 'gh pr view 5'",
    "env GH_TOKEN=x gh issue list",
    "gh run list",
    "gh api graphql --field=query={viewer{login}}",
    "gh api graphql -fquery={viewer{login}}",
    "gh api graphql -f query='query { viewer { login } }'",
    'gh api graphql -f query=\'{ repository(owner:"o", name:"r") { pullRequest(number:5) { state } } }\' -F n=5',
    "gh api graphql --raw-field query='query { x }'",
    "gh api graphql --paginate -f query='query($c:String){ x }' -F c=1",
    "gh issue view close",
    "echo gh issue close 5",
]


@pytest.fixture(autouse=True)
def _no_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)


@pytest.mark.parametrize(("command", "want"), [(c, ASK) for c in ASKS] + [(c, OK) for c in OKS])
def test_verdict(command: str, want: int, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("CHOCK_RAW_COMMAND", command)
        code = guard.run(command.split())
    err = capsys.readouterr().err
    assert code == want, err
    assert err.startswith("CONFIRM: " if want == ASK else "")

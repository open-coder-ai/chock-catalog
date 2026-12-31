<!-- chock:hooks:start (compiled by chock -- edit .agents/policies/block-unapproved-egress/) -->
```
block(egress): curl|wget|iwr upload, nc|socat|telnet, scp|rsync|sftp, ssh host cmd, aws s3|gsutil|az blob, git push|remote add <url> to host NOT in .chock/egress-allowlist.txt (default: registry); $(..)|$VAR in URL or hostname; write ~/.curlrc|~/.wgetrc; unusable allowlist file = refuse; curl -K refused
ask: interp HTTP -c, gh gist|file body|close|merge|release|api write, curl --proxy|--resolve|Host:. allow: GET, listed host, git push origin; floor_not_sandbox; no pragma passes: ask_person
```
<!-- chock:hooks:end -->

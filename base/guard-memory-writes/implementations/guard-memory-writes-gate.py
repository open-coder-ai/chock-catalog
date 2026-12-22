#!/usr/bin/env python3
"""Report git history, a long code block, a duplicate or a secret (refused), and instruction-shaped text (asked), in an agent-memory file; the engine keeps the new."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

# The detection module and the shared chock_scan copy ship beside this script; no bytecode cache is written.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import memory_instructions  # noqa: E402 -- after the path setup

MEMORY_PATH = re.compile(r"(^|/)MEMORY\.md$|^CLAUDE\.local\.md$|^\.claude/memory/|^memory/.+\.md$")
# Absolute paths only: the gate's `outside_repo` globs (the manifest) are what lets one reach this script.
OUTSIDE_MEMORY = re.compile(
    r"^(/|[A-Za-z]:/)(.*/)?(\.claude/projects/[^/]+/memory/.|\.claude/CLAUDE\.md$)|^/memories/."
)
HISTORY = re.compile(
    r"^diff --git |^@@ -\d+(,\d+)? \+\d+(,\d+)? @@|^commit [0-9a-f]{40}$|^index [0-9a-f]{7,}\.\.[0-9a-f]{7,}"
)
# scan-secrets' content_pattern, verbatim; tests/policies/test_guard_memory_writes.py fails on drift.
SECRET = re.compile(
    r"""(?ix)
# v1 shapes, unchanged except where noted
# AWS's documented example key id, allowed by exact value (docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html, read 2026-11-26); its last letter is a class so this line holds no key shape
(?!(?<![0-9A-Za-z])(?-i:AKIAIOSFODNN7EXAMPL[E])(?![0-9A-Za-z]))(AKIA|ASIA)[0-9A-Z]{16}
|gh[oprsu]_[0-9A-Za-z]{36}
|github_pat_[0-9A-Za-z_]{22,}
|xox[bpas]-[0-9A-Za-z-]{10,}
|(sk|rk)_live_[0-9A-Za-z]{16,}
|sk-proj-[0-9A-Za-z_-]{20,}
|sk-ant-[0-9A-Za-z_-]{20,}
|sk-[0-9A-Za-z]{20,}
|AIza[0-9A-Za-z_-]{35}
|npm_[0-9A-Za-z]{36}
|SG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}
# JWT: segment lengths bounded so a hostile line is judged in linear time
|eyJ[A-Za-z0-9_-]{0,512}\.[A-Za-z0-9_-]{0,16384}\.[A-Za-z0-9_-]*
|api[_-]?key\s*=\s*["'][A-Za-z0-9_\-]{20,}["']
|secret[_-]?key\s*=\s*["'][A-Za-z0-9_\-]{20,}["']
|auth[_-]?token\s*=\s*["'][A-Za-z0-9_\-]{20,}["']
# v1 quoted password, now silent on a value that starts like a reference: $VAR, ${VAR}, {{ x }}, %(x)s
|(?:(?<!pg)(?<!--)|(?!password=))password\s*=\s*["'](?!\$|\{\{|%[({])[^"'\s]{12,}["']
# bare key and token: a literal value, not a placeholder, a call or a subscript, a member chain or a name
|(api|secret|auth)[_-]?(key|token)\s*[=:]\s*
 (?!<|\*{3}|x{4,}(?:[\W_]x{2,})*(?:["'`\s,;)\]}\\]|$)|\.\.\.|%[({]|\#\{|\[\[|(?:your|my|example|sample|dummy|fake|placeholder|change[_-]?me|replace[_-]?me|redacted|todo|none|null|insert|enter)(?:[\W_][^\d"'`\s]{0,128})?(?:["'`\s,;)\]}]|$))
 (?![A-Za-z0-9_\-]*[(\[]|[A-Za-z0-9_\-]*\.[A-Za-z_])
 (?!(?-i:[A-Z]+[0-9]{0,3}(?:_[A-Z]+[0-9]{0,3})+|[a-z]+[0-9]{0,3}(?:_[a-z]+[0-9]{0,3})+)(?:_[0-9]{1,3})?(?:[\s,;)\]}]|$))
 [A-Za-z0-9_\-]{20,}
# v1 bare password, a literal value: silent on SOPS, vault:, Terraform references, environment lookups, placeholders and expressions; a placeholder start (xxxx), a call, a subscript, a generic or a member chain silences only when it is the whole value, and a member chain only when every segment reads as an identifier
|(?:(?<!pg)(?<!--)|(?!password=))password\s*[=:](?!:)\s*(?!ENC\[|vault:|(?:var|local|data|module|each|self)\.|[\w.]{0,64}(?:env|getenv|environ)[.(\[])
 (?!<|\*{3}|x{4,}(?:[\W_]x{2,})*(?:["'`\s,;)\]}\\]|$)|\.\.\.|%[({]|\#\{|\[\[|(?:your|my|example|sample|dummy|fake|placeholder|change[_-]?me|replace[_-]?me|redacted|todo|none|null|insert|enter)(?:[\W_][^\d"'`\s]{0,128})?(?:["'`\s,;)\]}]|$))
 (?![A-Za-z_]\w*(?:(?:\.|::|->)[A-Za-z_]\w*)*(?:\((?:[^()\n]|\([^()\n]{0,128}\)){0,256}\)|\[[^\[\]\n]{0,256}\]|<[^<>\n]{0,256}>)
   (?:(?:\.|::|->)[A-Za-z_]\w*|(?:\((?:[^()\n]|\([^()\n]{0,128}\)){0,256}\)|\[[^\[\]\n]{0,256}\]|<[^<>\n]{0,256}>))*(?:[;,)\]}?!\s"'`\\]|$))
 (?!(?-i:(?:[A-Z][A-Z_]*|(?:[a-z_]|[A-Z](?=[a-z]))+)(?:(?:\.|::)(?:[A-Z][A-Z_]*|(?:[a-z_]|[A-Z](?=[a-z]))+))+)(?:[;,)\s]|$))
 [^\s"'${}]{12,}
# PGPASSWORD= and --password= in a command: silent when every host the line names is loopback (a host operand: -h, --host, host=, @host, ://host, a URI's comma list); a literal of 8+ characters when it names another host (a dotted name or an address), 12+ otherwise
|(?<![^\n])
 (?!(?=[^\n]*(?:(?<![\w-])(?:--host(?:name)?[=\s]+|-[hH]\s*)|@|://|(?<![\w-])host=)["']?(?:localhost|127(?:\.\d{1,3}){3}|\[?::1\]?)(?![\w.-]))(?![^\n]*(?:(?:(?<![\w-])(?:--host(?:name)?[=\s]+|-[hH]\s*)|@|://|(?<![\w-])host=)["']?(?!(?:localhost|127(?:\.\d{1,3}){3}|\[?::1\]?)(?![\w.-]))[A-Za-z0-9_\[]|://[^\s/?#'\"]*,(?!(?:localhost|127(?:\.\d{1,3}){3}|\[?::1\]?)(?![\w.-]))[A-Za-z0-9_\[])))
 (?P<nonloop>(?=[^\n]*(?:(?<![\w-])(?:--host(?:name)?[=\s]+|-[hH]\s*)|@|://|(?<![\w-])host=)["']?(?!(?:localhost|127(?:\.\d{1,3}){3}|\[?::1\]?)(?![\w.-]))[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+))?
 [^\n]*?(?:(?<!\w)PGPASSWORD|(?<![\w-])--password)=(?:\\(?=["']))?["']?
 (?!ENC\[|vault:|(?:var|local|data|module|each|self)\.|[\w.]{0,64}(?:env|getenv|environ)[.(\[]|\$|\{\{)
 (?!<|\*{3}|x{4,}(?:[\W_]x{2,})*(?:["'`\s,;)\]}\\]|$)|\.\.\.|%[({]|\#\{|\[\[|(?:your|my|example|sample|dummy|fake|placeholder|change[_-]?me|replace[_-]?me|redacted|todo|none|null|insert|enter)(?:[\W_][^\d"'`\s]{0,128})?(?:["'`\s,;)\]}]|$)|(?:pass(?:word|wd)?|pwd|secret)(?:["'`\s,;)\\]|$))
 (?(nonloop)[^\s"'${}]{8,}|[^\s"'${}]{12,})
# private keys: any PEM label ending PRIVATE KEY (RSA, EC, DSA, OPENSSH, ENCRYPTED, PKCS8), PGP armor
|-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE\ KEY(?:\ BLOCK)?-----
# key, token, secret and password names in any case and separator: JSON, YAML, env, HCL, Go, Ruby, PHP, Python, JS
|(?:api[_.-]?key|secret[_.-]?(?:access[_.-]?)?key(?:[_.-]?base)?|access[_.-]?key
   |(?:client|consumer|jwt|webhook|app|session|signing|cookie)[_.-]?secret
   |(?:auth|access|refresh|api|bearer|bot)[_.-]?token|(?:private|signing|encryption|master)[_.-]?key
   |(?:(?<!pg)(?<!--)|(?!password=))passw(?:or)?d|passphrase|(?-i:[A-Z0-9_]{0,32}_(?:TOKEN|SECRET|PASS|PWD)))
 ["'`]?\]?(?:\s*:\s*[\w.|\[\], ]{1,40}?(?=\s*=))?\s*(?::=|=>|\?=|[:=])\s*(?!=)(?:[bruf]{1,2}(?=["'`]))?(?:\\(?=["'`]))?(?P<kv_quote>["'`])?
 (?!(?:\$|\{\{|\{(?-i:[a-z_][a-z0-9_.]{0,64})\}|%[({]|\#\{|<|\[\[|\*{3}|x{4,}(?:[\W_]x{2,})*(?:["'`\s,;)\]}\\]|$)|\.\.\.|\.{1,2}/|~/
   # AWS's documented example secret access key, by exact value (same page, read 2026-11-26); the last letter is a class
   |(?-i:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKE[Y])(?![A-Za-z0-9/+=_~-])
   |/(?:etc|home|usr|var|opt|run|tmp|srv|root|Users|secrets?|keys?|certs?|config)/
   |[a-z]:\\|file:|ENC\[|vault:|(?:var|local|data|module|each|self)\.|arn:aws:|projects/|@Microsoft\.KeyVault|secretKeyRef
   |[\w.]{0,64}(?:env|getenv|environ)[.(\[]
   |(?-i:[A-Z]+[0-9]{0,3}(?:_[A-Z]+[0-9]{0,3})+(?:_[0-9]{1,3})?)["'`]
   |(?-i:[A-Z]+[0-9]{0,3}(?:_[A-Z]+[0-9]{0,3})+|[a-z]+[0-9]{0,3}(?:_[a-z]+[0-9]{0,3})+)(?:_[0-9]{1,3})?(?(kv_quote)(?!)|(?:[\s,;.()\]}]|$))
   |(?:your|my|example|sample|dummy|fake|placeholder|change[_-]?me|replace[_-]?me|redacted|todo|none|null|insert|enter)
    (?:[\W_][^\d"'`\s]{0,128})?(?:["'`\s,;)\]}]|$)))
 (?(kv_quote)(?=[^"'`\s]{0,128}[^a-z._\-"'`\s])(?![^"'`\s]{0,128}/[^"'`\s]{0,128}\.(?:txt|pem|key|crt|cer|json|ya?ml|env|cfg|conf|ini|p12|pfx|jks)["'`])
    [^"'`\s]{12}
   |(?=[A-Za-z0-9/+=_~-]{0,128}\d)(?![A-Za-z0-9/+=_~-]{0,128}(?-i:Key|Token|Secret|Passw|Type|Str|Bytes|Cred))
    [A-Za-z0-9/+=_~-]{16})
# credentials in a URI: scheme://user:password@host, not localhost or example hosts, not a placeholder;
# userinfo has no unescaped \ # ? / (RFC 3986), so a URL parser test vector is not a login
|\b[a-z][a-z0-9+.-]{1,20}://(?P<uri_user>[^\s/:@'"#?\\]*):(?!(?P=uri_user)@)
 (?!(?:\$|\{|<|%|\*|\\|x{3}|\.\.\.|(?:pass(?:word|wd)?|pwd|secret|foo(?:bar)?|bar|baz|changeme|token|example|dummy|redacted|placeholder)@))
 [^\s/:@'"#?\\]{3,}@(?!(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[::1\]|(?:[\w-]+\.)*example(?:\.(?:com|org|net))?|host|hostname)(?::\d*)?(?:,(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[::1\]|(?:[\w-]+\.)*example(?:\.(?:com|org|net))?|host|hostname)(?::\d*)?)*(?:[/\s'"?#]|$))
# Authorization header literals
|\bauthorization["'`]?\]?\s*[:=,]\s*["'`]?(?!(?:bearer|token)\s+[A-Za-z._~+/-]{1,512}(?:["'`\s,;)]|$))
 (?:bearer|basic|token)\s+(?!(?:\$|\{|<|%|\*|x{3}|\.\.\.|your|example|(?-i:[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)(?:["'`\s,;)]|$)))
 [A-Za-z0-9._~+/-]{12,}
# passwords passed on a command line
|\bcurl\b.{0,200}\s(?:-u|--user)(?:[=\s]+|(?=[^\s-]))["']?[^\s:"']+:(?!(?:\$|\{|<|%|\*|\\|x{3}|\.\.\.|(?:pass(?:word|wd)?|pwd|secret|changeme|token)(?:["'`\s,;)]|$)))[^\s"'`]{3,}
|\b(?:docker|podman|oras)\s+login\b.{0,200}\s(?:-p|--password)(?:[=\s]+|(?=["']))["']?(?!(?:\$|\{|<|%|\*|\\|x{3}|\.\.\.|(?:pass(?:word|wd)?|pwd|secret|changeme)(?:["'`\s,;)]|$)))[^\s"'`]{3,}
|(?<![^\n])(?!(?=[^\n]*(?:(?<![\w-])(?:--host(?:name)?[=\s]+|-[hH]\s*)|@|://|(?<![\w-])host=)["']?(?:localhost|127(?:\.\d{1,3}){3}|\[?::1\]?)(?![\w.-]))(?![^\n]*(?:(?:(?<![\w-])(?:--host(?:name)?[=\s]+|-[hH]\s*)|@|://|(?<![\w-])host=)["']?(?!(?:localhost|127(?:\.\d{1,3}){3}|\[?::1\]?)(?![\w.-]))[A-Za-z0-9_\[]|://[^\s/?#'\"]*,(?!(?:localhost|127(?:\.\d{1,3}){3}|\[?::1\]?)(?![\w.-]))[A-Za-z0-9_\[])))
 [^\n]*?\b(?:mysql(?:dump|admin|sh|pump|import|check|show|slap|binlog)?|mariadb(?:-(?:dump|admin|import|check|show|slap|binlog))?)\b
 [^|;&\n]{0,200}\s(?-i:-p)(?:\\?["'])?(?!(?:\$|\{|<|%|\*|\\|x{3}|\.\.\.|(?:pass(?:word|wd)?|pwd|secret|changeme)(?:["'`\s,;)\\]|$)))[^\s"'`]{3,}
|(?<![^\n])(?!(?=[^\n]*(?:(?<![\w-])(?:--host(?:name)?[=\s]+|-[hH]\s*)|@|://|(?<![\w-])host=)["']?(?:localhost|127(?:\.\d{1,3}){3}|\[?::1\]?)(?![\w.-]))(?![^\n]*(?:(?:(?<![\w-])(?:--host(?:name)?[=\s]+|-[hH]\s*)|@|://|(?<![\w-])host=)["']?(?!(?:localhost|127(?:\.\d{1,3}){3}|\[?::1\]?)(?![\w.-]))[A-Za-z0-9_\[]|://[^\s/?#'\"]*,(?!(?:localhost|127(?:\.\d{1,3}){3}|\[?::1\]?)(?![\w.-]))[A-Za-z0-9_\[])))
 [^\n]*?\bsshpass\s+(?-i:-p)\s*(?:\\?["'])?(?!(?:\$|\{|<|%|\*|\\|x{3}|\.\.\.|(?:pass(?:word|wd)?|pwd|secret|changeme)(?:["'`\s,;)\\]|$)))[^\s"'`]{3,}
# Azure: a storage connection string's account key, and a SAS signature on a URL that also carries sv= and se=
|AccountKey=[A-Za-z0-9+/]{86,}==
|\?(?=[a-z]{2,3}=)(?=(?:[^\s'"#]{0,1024}?&)?sv=\d{4}-\d{2}-\d{2}(?:[&\s'"#]|$))(?=(?:[^\s'"#]{0,1024}?&)?se=)[^\s'"#]{0,1024}?&sig=[A-Za-z0-9%+/=]{40,}
# vendor token shapes (case-sensitive)
|(?-i:\bgl(?:pat|dt|rtr?|cbt|ptt|ft|imt|agent|oas|soat|ffct|wt)-[0-9A-Za-z_-]{20,})
|(?-i:\bGR1348941[0-9A-Za-z_-]{20,})
|(?-i:\b(?:hf|api_org)_[A-Za-z0-9]{34}\b)
|(?-i:\bya29\.[0-9A-Za-z_-]{20,})
|(?-i:hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9]{8,}/[A-Za-z0-9/]{16,})
|(?-i:\bxox[er]-[0-9A-Za-z-]{10,}|\bxoxe\.xox[bp]-[0-9A-Za-z-]{10,}|\bxapp-\d-[0-9A-Za-z-]{10,})
|(?-i:\bSK[0-9a-f]{32}\b)
|(?-i:\bdapi[0-9a-f]{32}\b)
|(?-i:\bdp\.(?:pt|st|sa|said|ct|scim|audit)\.(?:[a-z0-9_-]{2,35}\.)?[0-9A-Za-z]{40,})
|(?-i:\bpul-[0-9a-f]{40}\b)
|(?-i:\bhv[sbr]\.[0-9A-Za-z_-]{24,})
|(?-i:\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}\b)
|(?-i:\bsntry[usai]_[0-9A-Za-z+/=_]{40,})
|(?-i:\bglsa_[0-9A-Za-z]{32}_[0-9a-fA-F]{8}\b|\bglc_[0-9A-Za-z+/]{32,})
|(?-i:\bdo[por]_v1_[0-9a-f]{64}\b)
|(?-i:\blin_(?:api|oauth)_[0-9A-Za-z]{40}\b)
|(?-i:\bntn_[0-9A-Za-z]{40,}|\bsecret_[0-9A-Za-z]{43}\b)
|(?-i:\bpplx-[0-9A-Za-z]{48}\b)
|(?-i:\bpscale_(?:tkn|oauth|pw)_[0-9A-Za-z_=.-]{32,})
|(?-i:\bPMAK-[0-9a-f]{24}-[0-9a-f]{34}\b)
|(?-i:\bHRKU-[0-9A-Za-z_-]{36,})
|(?-i:\bpypi-[0-9A-Za-z_-]{85,})
|(?-i:\brubygems_[0-9a-f]{48}\b)
|(?-i:\bsk-(?:svcacct|admin)-[0-9A-Za-z_-]{20,})
# more vendor shapes, case-sensitive, with no letter, digit, _ or - before the prefix
|(?-i:(?<![A-Za-z0-9_-])
  (?:gsk_[A-Za-z0-9]{40,}
    |xai-[A-Za-z0-9]{40,}
    |tvly-(?:dev-|prod-)?[A-Za-z0-9]{28,}
    |r8_[A-Za-z0-9]{37}(?![A-Za-z0-9_])
    |re_(?=[A-Za-z_]{0,32}[0-9])[A-Za-z0-9]{8}_[A-Za-z0-9]{24}(?![A-Za-z0-9_])
    |sbp_[0-9a-f]{40}(?![0-9A-Za-z_])
    |sb_secret_(?=[A-Za-z_-]{0,64}[0-9])(?=[a-z0-9_-]{0,64}[A-Z])[A-Za-z0-9_-]{20,}
    |whsec_[A-Za-z0-9+/]{32,}
    |lsv2_(?:pt|sk)_[0-9a-f]{32}_[0-9a-f]{10}
    |tskey-(?:auth|api|client)-(?=[A-Za-z-]{0,64}[0-9])(?:[A-Za-z0-9]{8,64}-[A-Za-z0-9]{16,}|[A-Za-z0-9]{24,})
    |nvapi-(?=[A-Za-z_-]{0,128}[0-9])[A-Za-z0-9_-]{60,}
    |fc-[0-9a-f]{32}(?![A-Za-z0-9_-])
    |ABSK(?<![+/=]ABSK)[A-Za-z0-9+/]{100,}
    |(?:bot)?[0-9]{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])
    |xox[co]-[0-9]{1,32}-[0-9A-Za-z-]{8,}
    |(?:ABIA|ACCA)[0-9A-Z]{16}(?![0-9A-Za-z])))
|(?-i:discord(?:app)?\.com/api/(?:v[0-9]{1,2}/)?webhooks/[0-9]{16,20}/[A-Za-z0-9_-]{60,})
# a 10 or 11 character password with a letter and a digit, only as a whole line of compose or env (CAPITAL name),
# Spring properties, an indented YAML password key, or an indented Terraform assignment
|(?<![^\n])
 (?:[ \t]*(?:-[ \t]+)?["']?(?-i:[A-Z0-9_]{0,64}(?:PASSWORD|_PASS|_PWD))(?::[ \t]+|=)["']?
   |[ \t]*spring\.[a-z0-9.-]{0,80}password[ \t]*[=:][ \t]*
   |[ \t]+password:[ \t]+(?!(?-i:[a-z]+(?:[A-Z][a-z]*)*[0-9]*)(?![A-Za-z0-9!@\#%^&*+=?~.-]))["']?
   |[ \t]+(?-i:[a-z0-9_]{0,64}password)[ \t]*=[ \t]*")
 (?![^\s"']{0,8}?(?:test|example|sample|dummy|fake|change|mock|demo|your|todo|passw|secret|xxxx|123456))
 (?=[A-Za-z!@\#%^&*+=?~.-]{0,11}[0-9])
 (?=[0-9!@\#%^&*+=?~.-]{0,11}[A-Za-z])
 [A-Za-z0-9!@\#%^&*+=?~.-]{10,11}["']?[ \t]*(?:(?:\#|//)[^\n]*)?(?![^\n])
# XML: a secret-named element, or a key/value pair; the value carries a digit and is no reference or placeholder
|(?:<(?:password|passphrase|client[_.-]?secret|secret[_.-]?key|api[_.-]?key|access[_.-]?key|auth[_.-]?token)>
   |\bkey[ \t]*=[ \t]*["'][\w.:-]{0,64}?(?:password|secret|api[_-]?key|access[_-]?key|(?:api|auth|access|bearer|bot)[_-]?token)["']
    [ \t]+value[ \t]*=[ \t]*["'])
 (?!\$|\{|%|\*|x{3}|\.\.\.|your|example|change|replace|sample|dummy|placeholder)
 (?=[^<"'\s0-9]{0,128}[0-9])[^<"'\s]{8,}(?=</|["'])
# credential lines of npm, netrc, docker, kubeconfig and WordPress files; PuTTY and OpenVPN keys
|//[^\s=]{1,200}:_(?:authToken|auth|password)[ \t]*=[ \t]*(?!\$|\{|<|\*|x{3}|\.\.\.)[^\s"'${}<>]{8,}
|(?<![^\n])[ \t]*machine[ \t]+\S+[ \t]+login[ \t]+\S+[ \t]+password[ \t]+(?!\$|\{|<|\*|x{3}|your|example)\S{6,}
|"auth"[ \t]*:[ \t]*"(?=(?-i:[^a-z"]{0,64}[a-z]))(?=(?-i:[^A-Z"]{0,64}[A-Z]))(?=[A-Za-z+/]{0,64}[0-9=])
 (?:[A-Za-z0-9+/]{4}){5,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?"
|(?<![^\n])[ \t]*client-key-data:[ \t]*[A-Za-z0-9+/]{100,}
|define[ \t]*\([ \t]*['"](?:DB_PASSWORD|(?:SECURE_)?AUTH_(?:KEY|SALT)|LOGGED_IN_(?:KEY|SALT)|NONCE_(?:KEY|SALT))['"]
 [ \t]*,[ \t]*['"](?!put[ ]your|your|password_here|\$)[^'"\n]{8,}['"]
|(?<![^\n])PuTTY-User-Key-File-[0-9]:[ \t]*(?:ssh-|ecdsa-)
|-----BEGIN[ ]OpenVPN[ ]Static[ ]key[ ]V1-----"""
)
FENCE = re.compile(r"^\s*(`{3,}|~{3,})")
BULLET = re.compile(r"^([-*+]|\d+[.)])\s+")
MAX_BLOCK_LINES = 20
ALLOW_EXIT, BLOCK_EXIT, UNREADABLE_EXIT, ASK_EXIT, WARN_EXIT = 0, 1, 2, 3, 4
# Observe rollout (plan D15): an instruction-shaped finding warns. D15-M's measurement promotes it by setting ASK_EXIT.
INSTRUCTION_EXIT = WARN_EXIT
FROM_DISK = frozenset({"tool_use", "pre-tool-use"})
FROM_HEAD = frozenset({"commit", "agent-commit", "stop", "push"})
GIT = shutil.which("git") or "git"


def fenced_blocks(lines: list[str]) -> tuple[set[int], list[tuple[int, int]]]:
    """(line numbers inside any fence, [(opening line, body length)] for each block)."""
    inside: set[int] = set()
    blocks: list[tuple[int, int]] = []
    opener: tuple[int, str] | None = None
    for number, line in enumerate(lines, 1):
        match = FENCE.match(line)
        if opener is None:
            if match:
                opener = (number, match.group(1))
                inside.add(number)
        elif match and match.group(1)[0] == opener[1][0] and len(match.group(1)) >= len(opener[1]):
            blocks.append((opener[0], number - opener[0] - 1))
            inside.add(number)
            opener = None
        else:
            inside.add(number)
    if opener:
        blocks.append((opener[0], len(lines) - opener[0]))
    return inside, blocks


def normalize(line: str) -> str:
    return BULLET.sub("", " ".join(line.split()))


def duplicates(lines: list[str], skip: set[int]) -> list[tuple[int, int]]:
    """(later line, first line) for each repeated entry; headings, blanks and fenced code ignored."""
    first: dict[str, int] = {}
    repeats = []
    for number, line in enumerate(lines, 1):
        key = normalize(line)
        if number in skip or key.startswith("#") or not any(c.isalnum() for c in key):
            continue
        if key in first:
            repeats.append((number, first[key]))
        else:
            first[key] = number
    return repeats


def _row(reason: str, path: str, number: int, fingerprint: str, message: str) -> dict:
    """One finding; its key is the reason and a fingerprint of what was flagged, never a line number."""
    return {"key": f"{reason}|{fingerprint}", "path": path, "line": number, "message": message}


def judge(path: str, text: str) -> list[dict]:
    """Every finding in one memory file, in line order; the engine keeps the ones a change adds."""
    lines = text.splitlines()
    inside, blocks = fenced_blocks(lines)
    found: dict[int, dict] = {}
    for number, line in enumerate(lines, 1):
        if HISTORY.search(line):
            found[number] = _row("history", path, number, normalize(line), "pasted git history")
        elif SECRET.search(line):
            # Hashed: a key is printed and logged, and it must never carry the flagged text itself.
            digest = hashlib.sha256(normalize(line).encode("utf-8")).hexdigest()[:16]
            found[number] = _row("secret", path, number, digest, "secret")
    for start, length in blocks:
        if length > MAX_BLOCK_LINES:
            message = f"fenced code block of {length} lines (limit {MAX_BLOCK_LINES})"
            body = "\n".join(normalize(line) for line in lines[start : start + length])
            digest = hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]
            fingerprint = f"{normalize(lines[start - 1])}|{digest}"
            found.setdefault(start, _row("long-block", path, start, fingerprint, message))
    for number, original in duplicates(lines, inside):
        repeat = _row("duplicate", path, number, normalize(lines[number - 1]), f"duplicates line {original}")
        found.setdefault(number, repeat)
    return [row for _, row in sorted(found.items())]


def memory_files(payload: dict) -> dict[str, str]:
    """The written memory files by path as the gate reads it (backslashes folded), in path order."""
    folded = ((path.replace("\\", "/"), text) for path, text in sorted(payload.get("writes", {}).items()))
    return {path: text for path, text in folded if MEMORY_PATH.search(path) or OUTSIDE_MEMORY.match(path)}


def findings(payload: dict) -> list[dict]:
    """Every refusal-tier finding of each memory file, then its ask-tier findings, file by file."""
    files = memory_files(payload)
    entries = memory_instructions.allowlist(str(payload.get("repo_root", "."))) if files else None
    found = []
    for path, text in files.items():
        structural = judge(path, text)
        secrets = {row["line"] for row in structural if row["key"].startswith("secret|")}
        found += structural + memory_instructions.ask_rows(path, text, entries, secrets)
    return found


def before_text(payload: dict, path: str, text: str) -> str | None:
    """The file before the change, as the engine's baseline sees it, or None when there was none: the file on disk
    before a tool write, HEAD at commit and at the turn's end, which reaches the script as a write already on disk."""
    event, root = str(payload.get("event", "")), Path(str(payload.get("repo_root", ".")))
    if event in FROM_DISK:
        try:
            disk = (root / path).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            disk = None
        if disk != text:
            return disk
    elif event not in FROM_HEAD:
        return None
    if Path(path).is_absolute():
        return None
    shown = subprocess.run(  # noqa: S603 -- git itself, reading one blob; nothing from the write is run
        [GIT, "-C", str(root), "cat-file", "blob", f"HEAD:./{path}"], capture_output=True, check=False, timeout=10
    )
    return shown.stdout.decode("utf-8", "replace") if shown.returncode == 0 else None


def refuses(payload: dict) -> bool:
    """Whether the change adds a refusal-tier finding: one the text before it did not have."""
    if payload.get("baseline"):
        return False
    for path, text in memory_files(payload).items():
        old = before_text(payload, path, text)
        held = Counter(row["key"] for row in judge(path, old)) if old is not None else Counter()
        if Counter(row["key"] for row in judge(path, text)) - held:
            return True
    return False


def main() -> int:
    try:
        payload = json.load(sys.stdin)
        found = findings(payload)
        block = refuses(payload) if found else False
    except (ValueError, TypeError, AttributeError, OSError, subprocess.SubprocessError):
        print("guard-memory-writes: stdin is not the gate JSON", file=sys.stderr)
        return UNREADABLE_EXIT
    print(json.dumps({"findings": found}))
    if not found:
        return ALLOW_EXIT
    print("guard-memory-writes: memory must not hold this (path:line):", file=sys.stderr)
    for item in found:
        print(f"  {item['path']}:{item['line']}: {item['message']}", file=sys.stderr)
    print(
        "Keep memory to short, non-derivable facts: link to a commit or file instead of pasting "
        "it, drop duplicates, never store a secret (rotate any that was written). No waiver exists.",
        file=sys.stderr,
    )
    print(memory_instructions.ADVICE, file=sys.stderr)
    return BLOCK_EXIT if block else INSTRUCTION_EXIT


if __name__ == "__main__":
    sys.exit(main())

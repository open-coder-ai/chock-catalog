# chock-catalog -- hero demo GIF
#
# Onboard a repo, get blocked committing a secret, fix it, then get blocked again for
# committing straight to main. Every command in this tape is real: rendering it re-runs
# `chock` against a throwaway repo and records what the tools actually print.
#
# Render:  vhs docs/assets/demo.tape        # writes docs/assets/demo.gif

Output docs/assets/demo.gif

Set Shell "bash"
Set FontSize 16
Set Width 1200
Set Height 640
Set Theme {"name": "Horizon", "background": "#0B1220", "foreground": "#D0DCF2", "cursor": "#FFDF99", "selection": "#24305C", "black": "#141E33", "red": "#F4B9B2", "green": "#9FE3C4", "yellow": "#F1CF9B", "blue": "#7AB4FF", "magenta": "#C9C5FF", "cyan": "#A8CDFF", "white": "#D0DCF2", "brightBlack": "#B3C0DA", "brightRed": "#F4B9B2", "brightGreen": "#9FE3C4", "brightYellow": "#FFDF99", "brightBlue": "#A8CDFF", "brightMagenta": "#C9C5FF", "brightCyan": "#D3E5FF", "brightWhite": "#FFFFFF"}
Set TypingSpeed 40ms
Set Padding 24

# --- hidden setup: a throwaway repo at a neutral, non-mktemp path so nothing the tools
# print during Show -- the hook installer echoes the absolute paths it writes to --
# leaks this machine's /tmp, /home or /root layout. /work is created for exactly this
# by the render recipe (mkdir -p /work && chown vhsuser /work) before `vhs` runs. -----
Hide
Type `export PS1='\[\e[38;2;255;223;153m\]> \[\e[0m\]'`
Enter
Type "export HOME=/work"
Enter
Type "rm -rf /work/demo && git -c init.defaultBranch=main init -q /work/demo && cd /work/demo"
Enter
Type "git config user.email demo@example.com && git config user.name Demo"
Enter
Type "git checkout -q -b feature/demo"
Enter
Type "clear"
Enter
Show

# --- 1. Onboard, adopt two guardrails from the catalog ---
Type "chock init ."
Enter
Sleep 700ms

Type "chock add scan-secrets"
Enter
Sleep 2600ms

Type "chock add protect-main-branch"
Enter
Sleep 2600ms

Type "chock sync --repo ."
Enter
Sleep 700ms

# --- 2. Commit a credential -> blocked ---
Type@15ms `echo 'AWS_KEY=AKIAIOSFODNN7EXAMPLE' > config.py && git add config.py && git commit -m "add config"`
Enter
Sleep 3500ms

# --- 3. Read it from the environment instead -> passes ---
Type@15ms `echo 'AWS_KEY = os.environ["AWS_KEY"]' > config.py && git add config.py && git commit -m "add config"`
Enter
Sleep 1700ms

# --- 4. Same repo, on main -> blocked, no secret involved this time ---
Type "git checkout -b main"
Enter
Sleep 500ms

Type "git commit --allow-empty -m notes"
Enter
Sleep 3500ms

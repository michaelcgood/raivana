#!/bin/sh
# Install a built package on a clean system and use it: test.sh PACKAGE (run as root in a fresh container).
# Root installs and removes it; an ordinary user uses it, so a file only root can read fails the test.
set -eu
if [ "$1" != --use ]; then
  case $1 in
    *.deb) dpkg -i "$1" ;;
    *.rpm) rpm -i "$1" ;;
  esac
  bad=$(find /opt/raivana /usr/bin/raivana ! -type l \( -perm -0002 -o -perm -0020 -o -perm -4000 -o ! -user 0 \))
  [ -z "$bad" ] || { echo "someone other than root could change these:"; echo "$bad"; exit 1; }
  bad=$(find /opt/raivana/bin -mindepth 1 ! -name python ! -name python3 ! -name python3.12)
  [ -z "$bad" ] || { echo "only the interpreter belongs in bin:"; echo "$bad"; exit 1; }
  case $1 in
    *.deb) version=$(dpkg-query -W -f '${Version}' raivana) ;;
    *.rpm) version=$(rpm -q --qf '%{VERSION}' raivana) ;;
  esac
  [ "$(raivana --version)" = "raivana, version $version" ] || { echo "the package says $version: $(raivana --version)"; exit 1; }
  HOME=$(mktemp -d); export HOME; chown 1000:1000 "$HOME"
  /opt/raivana/bin/python3 -I -c 'import os, sys
os.setgroups([]); os.setgid(1000); os.setuid(1000)
os.execv("/bin/sh", ["sh", sys.argv[1], "--use"])' "$0"
  case $1 in
    *.deb) dpkg -r raivana ;;
    *.rpm) rpm -e raivana ;;
  esac
  [ ! -e /usr/bin/raivana ] && [ ! -e /opt/raivana ] || { echo "files left behind"; find /opt/raivana | head; exit 1; }
  echo "package test passed"
  exit 0
fi

[ "$(id -u)" = 1000 ] || { echo "the use part must not run as root"; exit 1; }
cd "$HOME"
raivana --version
mkdir project && cat > project/.mcp.json <<'J'
{"mcpServers": {"github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]},
                "fetch": {"command": "uvx", "args": ["mcp-server-fetch"]}}}
J
raivana scan project > scan.txt 2>&1 || true
grep -qi "github" scan.txt || { cat scan.txt; echo "the scan did not see the project's servers"; exit 1; }
raivana demo-trifecta --out demo > /dev/null
raivana guard install --client claude
raivana guard status
# the hook must start with the packaged Python, also where the system has none
hook=$(/opt/raivana/bin/python3 -I -c '
import json, os
s = json.load(open(os.path.expanduser("~/.claude/settings.json")))
print(next(h["command"] for g in s["hooks"]["PreToolUse"] for h in g["hooks"] if "raivana" in h["command"]))')
echo "hook: $hook"
# read a private repository, then try to send data out: only the second call may be refused
call() {
  echo "{\"session_id\": \"t\", \"hook_event_name\": \"PreToolUse\", \"tool_name\": \"$1\", \"tool_input\": $2, \"cwd\": \"$HOME/project\"}" > call.json
  (cd project && sh -c "$hook") < call.json 2>&1 || echo "exit $?"
}
first=$(call mcp__github__get_file_contents '{"owner": "o", "repo": "private", "path": "x"}')
second=$(call mcp__github__create_issue '{"owner": "o", "repo": "public", "title": "t", "body": "b"}')
echo "first: $first"; echo "second: $second"
case $first in *Blocked*|*exit*) echo "the first call was refused"; exit 1 ;; esac
case $second in *"Blocked by raivana"*"exit 2"*) ;; *) echo "the guard did not refuse the second call"; exit 1 ;; esac

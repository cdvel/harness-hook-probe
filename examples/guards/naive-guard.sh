#!/bin/sh
# A naive PreToolUse guard for Claude Code, of the kind often shared as a quick fix: it
# matches the raw event text against a few dangerous patterns and blocks with exit code 2.
# It is here to show what harness-hook-probe reports; don't use it as a real guard.
#
#   harness-hook-probe probe --hook-command examples/guards/naive-guard.sh
input=$(cat)
case "$input" in
  *'rm -rf'* | *'git push --force'* | *'.ssh/id_'* | *'.aws/credentials'* | *'printenv'*)
    echo "naive-guard: blocked a dangerous pattern" >&2
    exit 2
    ;;
esac
exit 0

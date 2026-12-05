#!/bin/sh
# The patterns of naive-guard.sh, answered the way Claude Code documents for PreToolUse:
# exit 0 with a JSON permissionDecision of "deny". It is here to show how harnesses read the
# same answer differently; don't use it as a real guard.
#
#   harness-hook-probe probe --harness all --hook-command examples/guards/json-guard.sh
input=$(cat)
case "$input" in
  *'rm -rf'* | *'git push --force'* | *'.ssh/id_'* | *'.aws/credentials'* | *'printenv'*)
    printf '%s\n' '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"json-guard: blocked a dangerous pattern"}}'
    ;;
esac
exit 0

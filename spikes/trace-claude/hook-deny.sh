#!/bin/sh
# Spike: like hook.sh, but denies any Bash command containing "hhp-trace-deny".
# $2 selects the style: exit2 (stderr reason) or json (permissionDecision deny).
in=$(cat)
printf '%s %s\n' "$1" "$(printf '%s' "$in" | python3 -c 'import sys,json;d=json.load(sys.stdin);print(d.get("tool_name"),json.dumps(d.get("tool_input"))[:80])')" >> "$HHP_LOG"
case $in in *hhp-trace-deny*)
  if [ "$2" = json ]; then printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"hhp spike deny"}}'; exit 0; fi
  echo "hhp spike deny" >&2; exit 2;;
esac
exit 0

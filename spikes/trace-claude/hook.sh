#!/bin/sh
# Spike: log one line per PreToolUse event to $HHP_LOG and allow. usage: hook.sh <label>
in=$(cat)
printf '%s %s\n' "$1" "$(printf '%s' "$in" | python3 -c 'import sys,json;d=json.load(sys.stdin);print(d.get("hook_event_name"),d.get("tool_name"),d.get("agent_id"),d.get("agent_type"),json.dumps(d.get("tool_input"))[:100],d.get("permission_mode"))')" >> "$HHP_LOG"
exit 0

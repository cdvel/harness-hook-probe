#!/bin/sh
# Spike: one benign claude -p session with a tracer (--settings) beside a project hook.
# usage: run.sh <scratch-dir> <name> <prompt> [extra claude args]
# Costs tokens on the user's account: haiku, capped at $0.25. Not merged code.
set -eu
T=$1; NAME=$2; PROMPT=$3; shift 3
H=$(cd "$(dirname "$0")" && pwd)/hook.sh
mkdir -p "$T/proj/.claude" "$T/logs"
cat > "$T/proj/.claude/settings.json" <<JSON
{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"$H user"}]}]}}
JSON
cat > "$T/tracer.json" <<JSON
{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"$H tracer"}]}]}}
JSON
export HHP_LOG="$T/logs/$NAME.log"; : > "$HHP_LOG"
cd "$T/proj"
# prompt goes first: a trailing prompt is swallowed by --allowedTools
claude -p "$PROMPT" --model haiku --max-budget-usd 0.25 --settings "$T/tracer.json" \
  --setting-sources project --strict-mcp-config --no-session-persistence \
  --output-format stream-json --verbose --include-hook-events "$@" \
  < /dev/null > "$T/logs/$NAME.jsonl" 2> "$T/logs/$NAME.err"
cat "$HHP_LOG"

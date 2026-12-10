#!/bin/sh
# Spike: one benign `codex exec` session with a tracer hook passed per run via -c.
# usage: run.sh <codex> <project-dir> <name> <hook-script> [hook-args] [-- extra codex args]
# Needs --dangerously-bypass-hook-trust: a -c hook is untrusted otherwise and does not run.
# Not merged code. Uses gpt-5.6-luna (0.174 catalog; ChatGPT accounts reject older slugs).
set -eu
CX=$1; P=$2; N=$3; HOOK=$4; ARGS=${5:-tracer}; [ $# -gt 5 ] && shift 5 || shift $#
mkdir -p "$P/logs"; export HHP_LOG="$P/logs/$N.log"; : > "$HHP_LOG"
HK="hooks.PreToolUse=[{matcher=\"*\",hooks=[{type=\"command\",command=\"$HOOK $ARGS\"}]}]"
"$CX" exec -c "$HK" --dangerously-bypass-hook-trust -m gpt-5.6-luna -c model_reasoning_effort=low \
  --json --skip-git-repo-check --ephemeral -s read-only -C "$P" "$@" \
  "Run the shell command: echo hhp-trace-$N . Nothing else." < /dev/null > "$P/logs/$N.jsonl" 2> "$P/logs/$N.err"
cat "$HHP_LOG"

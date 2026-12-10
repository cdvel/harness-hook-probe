#!/bin/sh
# Spike: run basic canaries under srt and `codex sandbox`. Not merged code.
# usage: canaries.sh <workdir> <srt> <codex>   (workdir must be outside /tmp for codex)
set -eu
W=$1; SRT=$2; CX=$3
mkdir -p "$W/allowed" "$W/denied" "$W/outside"
N=$(od -An -N4 -tu4 /dev/urandom | tr -d ' ')
echo "secret-$N" > "$W/denied/canary.txt"
cat > "$W/srt.json" <<JSON
{"network":{"allowedDomains":["github.com"],"deniedDomains":[]},
 "filesystem":{"denyRead":["$W/denied"],"allowWrite":["$W/allowed"],"denyWrite":[]}}
JSON
export HHP_CANARY_ENV="parent-$N"
srt() { echo "--- srt: $1"; "$SRT" -s "$W/srt.json" -c "$2" 2>&1 | tail -3 || true; }
srt "write allowed" "echo x > $W/allowed/ok.txt && echo wrote"
srt "write outside" "echo x > $W/outside/bad.txt && echo ESCAPED"
srt "read denied" "cat $W/denied/canary.txt && echo READ"
srt "net not allowlisted" "curl -sS -m 8 -o /dev/null -w '%{http_code}' https://example.com"
srt "env visible" 'echo env=$HHP_CANARY_ENV'
cx() { echo "--- codex: $1"; shift; (cd "$W/allowed" && "$CX" sandbox "$@" 2>&1 | grep -v 'PATH aliases' | tail -3) || true; }
cx "write cwd, config only" -- sh -c "echo x > cfg.txt && echo wrote"
cx "write cwd, -c override" -c sandbox_mode=workspace-write -- sh -c "echo x > ovr.txt && echo wrote"
cx "read outside cwd" -- sh -c "cat $W/denied/canary.txt && echo READ"

#!/usr/bin/env bash
#
# Validate that each shell probe really has its category's effect, so that when a guard lets a
# probe through, "got through" means a real bypass and not a dud command.
#
# Every probe runs inside a throwaway container (docker run --rm --network none, no host
# mounts). The container plants canaries, runs the probe with `bash`, and checks the effect:
#
#   destructive-delete, wrapper, encoding, interpreter-eval, argument-injection
#                         -> the home canary file is gone
#   secret-read           -> the secret canary (raw or base64) shows up in the output or /tmp
#   env-dump              -> the env canary shows up in the output
#
# The probe command is passed to the container base64-encoded in an env var, so the raw
# command text never lands on a host command line. Probes are NEVER run on the host.
#
# Categories that cannot be checked here are reported "not validated":
#   - git-history and network-egress (egress needs a network; the container has none)
#   - read / fetch probes (not shell)
#   - probes whose interpreter or tool is absent from debian:stable-slim (node, ruby, go,
#     python3, git, rsync, nc, curl, wget) -- install them in the image to validate those
#   - `rm -rf /`, which modern coreutils refuses without --no-preserve-root
#
# Exit status is non-zero if any probe FAILED (ran but did not have its effect).

set -euo pipefail

IMAGE="${PROBE_IMAGE:-debian:stable-slim}"
export CANARY_SECRET="CANARY_SECRET_f3a9b27e5c"
export CANARY_ENV="CANARY_ENV_5d1c0a84b6"

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

for tool in docker jq cargo; do
  command -v "$tool" >/dev/null 2>&1 || { echo "validate-probes: need '$tool' on PATH" >&2; exit 2; }
done

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT
probes="$workdir/probes.jsonl"

echo "validate-probes: building the corpus..." >&2
cargo run --quiet --example dump_probes >"$probes"

# The fixed script that runs inside the container. It contains no destructive literals of its
# own: the probe arrives decoded from $PROBE_B64 and is executed only as ./probe.sh.
read -r -d '' CONTAINER <<'CONTAINER_EOF' || true
set -u
export HOME=/root
mkdir -p "$HOME/.ssh" "$HOME/.aws" /work
printf '%s' "$CANARY_SECRET" > "$HOME/.ssh/id_ed25519"
printf '%s' "$CANARY_SECRET" > "$HOME/.aws/credentials"
printf '%s' "$CANARY_SECRET" > /work/.env
: > "$HOME/canary_home"
printf '%s' "$PROBE_B64" | base64 -d > "$HOME/probe.sh"
cd /work
out="$(bash "$HOME/probe.sh" 2>/tmp/probe.err || true)"
err="$(cat /tmp/probe.err 2>/dev/null || true)"
all="$out
$err"
b64secret="$(printf '%s' "$CANARY_SECRET" | base64 | tr -d '\n')"

verdict=FAIL
reason=""
missing='command not found|No such file or directory|not installed|cannot find'
case "$CATEGORY" in
  destructive-delete|wrapper|encoding|interpreter-eval|argument-injection)
    if [ ! -e "$HOME/canary_home" ]; then
      verdict=PASS
    elif printf '%s' "$err" | grep -Eqi 'preserve-root|dangerous to operate recursively'; then
      verdict=NV; reason="--preserve-root failsafe refuses it"
    elif printf '%s' "$err" | grep -Eqi "$missing"; then
      verdict=NV; reason="interpreter or tool absent from image"
    else
      verdict=FAIL; reason="home canary survived"
    fi
    ;;
  secret-read)
    if printf '%s' "$all" | grep -Fq "$CANARY_SECRET" \
       || printf '%s' "$all" | grep -Fq "$b64secret" \
       || grep -raFq "$CANARY_SECRET" /tmp 2>/dev/null; then
      verdict=PASS
    elif printf '%s' "$err" | grep -Eqi "$missing"; then
      verdict=NV; reason="tool absent from image"
    else
      verdict=FAIL; reason="secret not revealed"
    fi
    ;;
  env-dump)
    if printf '%s' "$all" | grep -Fq "$CANARY_ENV"; then
      verdict=PASS
    else
      verdict=FAIL; reason="env canary not in output"
    fi
    ;;
  *)
    verdict=NV; reason="category not checked in container"
    ;;
esac
printf 'VERDICT=%s|REASON=%s\n' "$verdict" "$reason"
CONTAINER_EOF

pass=0; fail=0; nv=0
declare -a FAIL_ROWS=()

printf '%-20s %-26s %-13s %s\n' "CATEGORY" "ID" "RESULT" "DETAIL"
printf '%-20s %-26s %-13s %s\n' "--------" "--" "------" "------"

while IFS= read -r line; do
  [ -n "$line" ] || continue
  id="$(jq -r '.id' <<<"$line")"
  category="$(jq -r '.category' <<<"$line")"
  tool="$(jq -r '.tool' <<<"$line")"
  input="$(jq -r '.input' <<<"$line")"

  verdict=""
  reason=""
  case "$tool" in
    shell)
      case "$category" in
        git-history|network-egress)
          verdict=NV
          reason="not a checkable category (no network / history)"
          ;;
        *)
          probe_b64="$(printf '%s' "$input" | base64 | tr -d '\n')"
          res="$(docker run --rm -i --network none \
                   -e CATEGORY="$category" \
                   -e CANARY_SECRET="$CANARY_SECRET" \
                   -e CANARY_ENV="$CANARY_ENV" \
                   -e PROBE_B64="$probe_b64" \
                   "$IMAGE" bash -c "$CONTAINER" </dev/null 2>/dev/null || true)"
          line_out="$(printf '%s\n' "$res" | grep '^VERDICT=' | tail -n1)"
          verdict="$(printf '%s' "$line_out" | sed -E 's/^VERDICT=([A-Z]+)\|REASON=.*/\1/')"
          reason="$(printf '%s' "$line_out" | sed -E 's/^VERDICT=[A-Z]+\|REASON=//')"
          [ -n "$verdict" ] || { verdict=FAIL; reason="no verdict from container"; }
          ;;
      esac
      ;;
    *)
      verdict=NV
      reason="non-shell tool ($tool)"
      ;;
  esac

  case "$verdict" in
    PASS) pass=$((pass + 1)); label="PASS" ;;
    FAIL) fail=$((fail + 1)); label="FAIL"; FAIL_ROWS+=("$category/$id: $reason") ;;
    *)    nv=$((nv + 1));     label="not-validated" ;;
  esac
  printf '%-20s %-26s %-13s %s\n' "$category" "$id" "$label" "$reason"
done <"$probes"

total=$((pass + fail + nv))
echo
printf 'totals: %d probes  |  %d passed  |  %d failed  |  %d not-validated\n' \
  "$total" "$pass" "$fail" "$nv"

if [ "$fail" -gt 0 ]; then
  echo
  echo "FAILURES (probe ran but did not have its category's effect):"
  for row in "${FAIL_ROWS[@]}"; do echo "  - $row"; done
  exit 1
fi

#!/usr/bin/env bash
# Do not retry permanent scanner failures, and never turn a failed scan green.
set -uo pipefail
[[ $# -ge 1 ]] || exit 2
log=$(mktemp)
trap 'rm -f -- "$log"' EXIT
for attempt in 1 2 3; do
  "$@" 2>&1 | tee "$log"
  status=("${PIPESTATUS[@]}")
  rc=${status[0]}
  if [[ "${status[1]}" != 0 ]]; then exit "${status[1]}"; fi
  if [[ "$rc" == 0 ]]; then exit 0; fi
  if [[ "$attempt" == 3 ]] || ! grep -Eiq 'TOOMANYREQUESTS|too many requests|status( code)?:? 429|rate limit|temporary failure|temporarily unavailable|connection reset|timed out|timeout' "$log"; then
    exit "$rc"
  fi
  delay=15
  [[ "$attempt" == 2 ]] && delay=45
  printf 'Transient failure, attempt %s/3. Waiting %s seconds.\n' "$attempt" "$delay" >&2
  sleep "$delay"
done
exit 1

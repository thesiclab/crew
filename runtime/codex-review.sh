#!/usr/bin/env bash
# Run one queued Codex review. --security selects the independent security role.
# The site configuration selects each profile's default. See review-core for round rules.
set -euo pipefail
HERE=$(dirname "$(readlink -f -- "$0")")
args=("$@")
profile=codex
if [[ ${1:-} == --security ]]; then profile=codex-security; shift; fi
case "${1:-}" in
    --help|-h) sed -n '2,3p' "$0"; exit 0 ;;
    --print-security-prompt|--print-provenance-prompt) exec "$HERE/review-core" "$profile" "$@" ;;
esac
if [[ -z ${CREW_SET:-} ]]; then exec "$HERE/crew" review-one "${args[@]}"; fi
exec "$HERE/review-core" "$profile" "$@"

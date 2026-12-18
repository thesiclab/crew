#!/usr/bin/env bash
# Standalone outside-build remains raw, even though crew build now runs the pipeline.
set -euo pipefail
HERE=$(dirname -- "$(readlink -f -- "$0")")
HELPERS=/usr/local/lib/crew-separated
if [[ -z ${CREW_SET:-} ]]; then
    if [[ ${1:-} == --help || ${1:-} == -h ]]; then exec "$HERE/outside-build-raw" "$@"; fi
    exec "$HERE/crew" build --build-only "$@"
fi
if [[ -n ${CREW_PIPELINE_FIX_SHA:-} ]]; then
    exec /usr/bin/python3 -I "$HELPERS/crew-pipeline.py" --fix-build "$HERE" "$@"
fi
exec "$HERE/outside-build-raw" "$@"

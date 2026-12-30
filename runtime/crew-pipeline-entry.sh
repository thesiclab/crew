#!/usr/bin/env bash
# Dispatch to the build pipeline, the raw tools, or diagnostics.
set -euo pipefail
HERE=$(dirname -- "$(readlink -f -- "$0")")
HELPERS=/usr/local/lib/crew-separated
case ${1:-} in
    doctor) shift; exec /usr/bin/python3 -IB "$HELPERS/crew-doctor.py" "$HERE" "$@" ;;
    build)
        shift
        if [[ ${1:-} == --build-only ]]; then
            shift; exec "$HERE/crew-raw" build "$@"
        fi
        exec /usr/bin/python3 -I "$HELPERS/crew-pipeline.py" "$HERE" "$@" ;;
    -h|--help|'')
        echo 'Crew: separated local build and review'
        echo '  crew build [--build-only] --src REPO --ref REF --spec FILE [--model-id PROVIDER/ID]'
        echo '  crew build --round2 RECEIPT [--model-id PROVIDER/ID]'
        echo '  crew review --src REPO --ref REF --prompt FILE [--model-id PROVIDER/ID]'
        echo '  crew fix --triage FILE [--ids C:F1,S:F1] [--model-id PROVIDER/ID]'
        echo '  crew doctor [--live] | crew status [BUILD] | crew history --backfill'
        echo '  crew mark BUILD STATE [DETAIL] | crew close BUILD STATE DETAIL'
        echo '  crew boss {status|check|inbox|decide}'
        exit 0 ;;
esac
exec "$HERE/crew-raw" "$@"

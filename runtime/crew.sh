#!/usr/bin/env bash
# Reserve a slot for the build or review engine.
set -euo pipefail
umask 077
export LC_ALL=C
HERE=$(dirname "$(readlink -f -- "$0")")
LOCK_DIR=/run/crew
POOL_HELPER=/usr/local/lib/crew-separated/crew_pool.py

pool() { /usr/bin/python3 -IB "$POOL_HELPER" "$@"; }
load_sets() {
    local counts b r i
    reviewers=() builders=()
    counts=$(pool) || exit 2
    read -r b r <<<"$counts"
    for ((i=1; i<=r; i++)); do reviewers+=("crew-r$i"); done
    for ((i=1; i<=b; i++)); do builders+=("crew-b$i"); done
}

usage() {
    echo 'usage: crew review --src REPO --ref REF --prompt FILE'
    echo '       crew build --src REPO --ref REF --spec FILE [--name LABEL]'
    echo '       crew fix --triage FILE [--ids C:F1,S:F1] | crew status [BUILD]'
    echo '       crew mark BUILD {reviewing|pr-open} [PR_URL]'
    echo '       crew close BUILD {merged|set-aside} DETAIL | crew history --backfill'
    echo '       crew boss {status|check|inbox|decide}'
}
die() { echo "crew: $*" >&2; exit 2; }

# Status only displays a name while its lock is held. Never treat a label as shell input.
status() {
    local set fd label rc
    printf 'builders: %d; reviewers: %d\n' "${#builders[@]}" "${#reviewers[@]}"
    for set in "${reviewers[@]}" "${builders[@]}"; do
        [[ -f "$LOCK_DIR/$set" ]] || die "$LOCK_DIR/$set is missing; run the crew installer"
        exec {fd}<"$LOCK_DIR/$set"
        if flock -s -n -E 75 "$fd"; then
            printf '%s free\n' "$set"
        else
            rc=$?; [[ $rc = 75 ]] || die "cannot check $set (flock exit $rc)"
            label=; IFS= read -r label <&"$fd" || true
            [[ $label =~ ^[a-zA-Z0-9._-]{1,100}$ ]] || label='(starting)'
            printf '%s busy %s\n' "$set" "$label"
        fi
        exec {fd}<&-
    done
    shopt -s nullglob
    recent 'Recent reviews' "$HOME/reviews/"*.md
}
recent() {
    printf '%s:\n' "$1"; shift
    if (( $# )); then ls -1td -- "$@" | sed -n '1,5p'; else echo '(none)'; fi
}

# Only the set files in the root-owned directory are used. Never truncate one until locked.
try_set() {
    local set=$1 wait=$2 path="$LOCK_DIR/$1" rc
    [[ -f "$path" ]] || die "$path is missing; run the crew installer"
    exec {lock_fd}<>"$path"
    if flock -x -w "$wait" -E 75 "$lock_fd"; then
        # An undo may have unlinked the file while this process was waiting.
        [[ "$path" -ef "/proc/$$/fd/$lock_fd" ]] || die 'crew was uninstalled while waiting'
        pool "$set" || exit 2
        printf '%s\n' "$name" >"$path" || die "cannot write the label for $set"
        export CREW_SET="$set"
        echo "crew: $set $name" >&2
        return 0
    else
        rc=$?
    fi
    exec {lock_fd}>&-
    [[ $rc = 75 ]] || die "cannot lock $set (flock exit $rc)"
    return 1
}

pick() {
    local role=$1 set i=0; shift
    for set; do try_set "$set" 0 && return 0; done
    echo "waiting for a free $role set" >&2
    while :; do
        # Bound the wait on a busy file so a different set can free up first.
        try_set "${@:i+1:1}" 0.1 && return 0
        for set; do try_set "$set" 0 && return 0; done
        i=$(( (i + 1) % $# ))
    done
}

name_from_args() {
    name=$1; shift
    while (( $# )); do
        case $1 in
            --name) (( $# >= 2 )) || break; name=$2; shift ;;
            --src|--prompt|--ref|--max-time|--review-model|--codex-model|--security-model|--judge-model|--format|--model|--model-id|--spec)
                (( $# >= 2 )) || break; shift ;;
        esac
        shift
    done
    [[ $name =~ ^[a-zA-Z0-9._-]{1,100}$ ]] || name='unnamed'
}

verb=${1:-}; if (( $# )); then shift; fi
case "$verb" in
    review)
        if [[ ${1:-} == -h || ${1:-} == --help ]]; then exec "$HERE/second-opinion" "$@"; fi
        load_sets
        name_from_args review "$@"
        pick reviewer "${reviewers[@]}"
        exec "$HERE/second-opinion" "$@" ;;
    review-one)
        load_sets
        name_from_args review "$@"
        pick reviewer "${reviewers[@]}"
        exec "$HERE/codex-review" "$@" ;;
    build)
        if [[ ${1:-} == -h || ${1:-} == --help ]]; then exec "$HERE/outside-build-raw" "$@"; fi
        load_sets
        name_from_args build "$@"
        pick builder "${builders[@]}"
        exec "$HERE/outside-build-raw" "$@" ;;
    fix)
        triage= ids= model_args=()
        while (( $# )); do
            case "$1" in
                --triage|--ids|--model-id) (( $# >= 2 )) && [[ -n $2 ]] || die "$1 needs a value" ;;
                *) die "unknown fix argument: $1" ;;
            esac
            case "$1" in --triage) triage=$2 ;; --ids) ids=$2 ;; --model-id) model_args=(--model-id "$2") ;; esac
            shift 2
        done
        [[ -n $triage ]] || die 'fix needs --triage <triage.md>'
        load_sets
        spec=$(mktemp)
        trap 'rm -f -- "$spec"' EXIT
        args=(); [[ -z $ids ]] || args+=("--ids=$ids")
        project=$("$HERE/review-judge" fix-spec "--triage=$triage" "--out=$spec" "${args[@]}")
        IFS=$'\t' read -r src sha <<<"$project"
        name="fix-$sha"
        pick builder "${builders[@]}"
        "$HERE/outside-build" --src "$src" --ref "$sha" --spec "$spec" --name "$name" "${model_args[@]}" ;;
    status)
        (( $# <= 1 )) || die 'status takes at most one build label or ID'
        if (( $# == 0 )); then load_sets; status; fi
        exec /usr/bin/python3 -IB "$HERE/../crew_tracker.py" status -- "$@" ;;
    mark|close)
        exec /usr/bin/python3 -IB "$HERE/../crew_tracker.py" "$verb" -- "$@" ;;
    history|boss)
        exec /usr/bin/python3 -IB "$HERE/../crew_tracker.py" "$verb" "$@" ;;
    -h|--help) usage ;;
    *) usage >&2; exit 2 ;;
esac

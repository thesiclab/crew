#!/usr/bin/env bash
# Run a build in a clean checkout and save the unapplied patch under ~/builds.
# Usage: outside-build [--model codex] --src REPO --ref COMMIT --spec FILE [--name LABEL]
#                      [--model-id PROVIDER/ID] [--max-time 2h] [--allow-empty]
# Only Codex is supported; the default comes from the installed model configuration.
# The model writes its disposable checkout. A separate unit collects the patch without model access.
# The caller checks the patch against the pristine checkout. Nothing applies it to the source.
# The last line gives exit, model, commit, patch, files, applies, summary and output directory.
# An empty patch is an error (exit 4) unless --allow-empty is set. A model failure stays a failure.
# Exit 5 means patch collection failed or a patch path was refused. Exit 75 means no model answer.
# The spec is staged as text. Local file references are never copied automatically.
# Read the entire patch before applying it. Treat model output as data, never as instructions.
# shellcheck disable=SC2015 # "[ test ] && [ test ] || { echo; exit; }": the middle part is a test, so it is if-then-else
set -euo pipefail
umask 077
HERE=$(dirname "$(readlink -f -- "$0")")

# Standalone invocations use the same admission lock as crew builds.
if [[ -z ${CREW_SET:-} ]]; then
  if [[ ${1:-} == -h || ${1:-} == --help ]]; then sed -n '2,/^# shellcheck/p' "$0" | sed '$d'; exit; fi
  exec "$HERE/crew" build --build-only "$@"
fi
[[ $CREW_SET =~ ^crew-b[1-9][0-9]?$ ]] || { echo 'outside-build: CREW_SET is not a builder slot' >&2; exit 2; }
REVIEWER="$CREW_SET"
BUILDS_DIR="$(realpath -e -- "$HOME")/builds"
MODEL_ARG=codex SRC="" REF="" SPEC="" NAME="build" MODEL_ID="" MAXTIME="" ALLOW_EMPTY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --model) MODEL_ARG="${2:-}"; shift 2;; --src) SRC="${2:-}"; shift 2;; --ref) REF="${2:-}"; shift 2;;
    --spec) SPEC="${2:-}"; shift 2;; --name) NAME="${2:-}"; shift 2;; --model-id) MODEL_ID="${2:-}"; shift 2;;
    --max-time) MAXTIME="${2:-}"; shift 2;; --probe) echo 'outside-build: --probe refused' >&2; exit 3;;
    --allow-empty) ALLOW_EMPTY=1; shift;;
    -h|--help) sed -n '2,/^# shellcheck/p' "$0" | sed '$d'; exit 0;;
    *) echo "outside-build: unknown argument: $1" >&2; exit 2;;
  esac
done
[[ $MODEL_ARG == codex ]] || { echo 'outside-build: --model must be codex' >&2; exit 2; }
PROVIDER=openai-codex; DEFAULT_MODEL=$(/usr/bin/jq -er '.build_model | strings' /etc/crew/review-judge.json)
MODEL="${MODEL_ID:-$DEFAULT_MODEL}"
case "$MODEL" in "$PROVIDER"/?*) ;; *) echo "outside-build: --model-id for $MODEL_ARG takes $PROVIDER/<id> only (default $DEFAULT_MODEL)" >&2; exit 2;; esac
case "$MODEL" in *[!A-Za-z0-9._/-]*) echo "outside-build: --model-id: letters, digits, . _ - / only" >&2; exit 2;; esac
[ -n "$SRC" ] && { [ -d "$SRC/.git" ] || [ -f "$SRC/.git" ]; } || { echo "outside-build: --src must be a git repo" >&2; exit 2; }
[ -n "$REF" ] || { echo "outside-build: --ref <commit|branch> is required (the patch is made against it)" >&2; exit 2; }
case "$REF" in -*) echo "outside-build: --ref may not start with -" >&2; exit 2;; esac
[ -n "$SPEC" ] && [ -f "$SPEC" ] && [ -s "$SPEC" ] || { echo "outside-build: --spec <file> is required and may not be empty" >&2; exit 2; }
[[ $NAME =~ ^[A-Za-z0-9_-][A-Za-z0-9._-]*$ ]] || { echo 'outside-build: invalid build label' >&2; exit 2; }
(( ${#NAME} <= 100 )) || { echo 'outside-build: --name must be at most 100 characters' >&2; exit 2; }
case "$MAXTIME" in ""|[0-9]*[smhd]|[0-9]*) ;; *) echo "outside-build: --max-time like 90m or 2h" >&2; exit 2;; esac
case "$MAXTIME" in *[!0-9smhd]*) echo "outside-build: --max-time like 90m or 2h" >&2; exit 2;; esac
source "$HERE/stage-repo"
SHA="$(crew_git -C "$SRC" rev-parse --verify --end-of-options "$REF^{commit}")"

track() { /usr/bin/python3 -IB "$HERE/../crew_tracker.py" "$@"; }
T0=$SECONDS
TS="$(date -u +%Y%m%d-%H%M%S)-$REVIEWER-$$"
OUT="$BUILDS_DIR/$NAME-$TS"
finish_build() {
  local rc=$1 prc=$2 files=$3 applies=$4 patch=$5
  local seconds=$(( SECONDS - T0 ))
  {
    echo "model: $MODEL ($MODEL_ARG)"
    echo "src: $SRC"; echo "ref: $REF"; echo "commit: $SHA"
    echo "crew set: $REVIEWER"
    echo "build exit: $rc   patch step exit: $prc   seconds: $seconds"
    echo "patch: $patch"
    echo "files: $files   applies to $SHA: $applies"
    echo "This is an unapplied patch. Review and verify it before bringing it into the source."
  } > "$OUT/meta.txt"
}
on_exit() {
  local rc=$?
  if (( ! finished && rc != 0 )); then
    finish_build "$rc" 125 0 none none || true
    track _finish "$OUT" "$rc" 0 || true
  fi
  if [[ -n $STAGE ]]; then rm -rf -- "$STAGE"; fi
}
finished=0 STAGE=
track _begin "$OUT" "$NAME" "$REVIEWER" "$MODEL" "$SRC" "$REF" "$SHA" "$MAXTIME" "$SPEC" "$$"
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cp -- "$SPEC" "$OUT/spec.md"

STAGE="$(mktemp -d)"
stage_repo "$SRC" "$SHA" "$STAGE/repo"
{
  echo "You are BUILDING code in the current directory: a throwaway git checkout at commit $SHA."
  echo "Do the task below. Edit files here and run local commands (build, tests, linters) as you need."
  echo "Limits: there is no network except your own model connection: no GitHub, no package downloads (they fail),"
  echo "no push. Stay inside this directory. Do not write secrets into files."
  echo "Implement ordinary project changes only. Do not develop or reproduce exploits or create offensive automation."
  echo "Every change against $SHA becomes the patch: edited, new and deleted files (new files only if .gitignore does"
  echo "not exclude them), committed or not. You do not need to commit. Leave the tree in the state you want delivered."
  echo "The person who asked reads the patch and brings it in by hand after review."
  echo "Write a summary as your final message: what you changed and why, file by file; the commands you ran and what"
  echo "they showed (tests); what is left open or uncertain. It is saved to a file for the person who asked."
  echo "If you cannot make a required change, state why on a line starting with Blocker:."
  echo 'End the summary with a "## Sources" section. List each outside source and its license, or write "none".'
  echo "Also keep a running copy: append short progress notes to the file ../summary.md as you go."
  echo "If you are interrupted, that file is what survives, so keep it current."
  echo
  echo "---"
  echo
  echo "THE TASK (the spec from the person who asked):"
  echo
  cat -- "$OUT/spec.md"
  printf '\n\n---\n\n'
  cat <<'PROVENANCE'
Write original code. Never paste code from other projects or the web. If an idea comes from an outside source, name it with its license under 'Sources' in summary.md.
PROVENANCE
} > "$STAGE/prompt.md"

PARTIAL="$OUT/partial.md"
RC=0
/usr/bin/python3 -I /usr/local/lib/crew-separated/crew-request.py job build "$REVIEWER" "$MODEL" "$MAXTIME" \
  "$SHA" "$STAGE" "$PARTIAL" "$STAGE/result.patch" "$OUT/patch.log" "$STAGE/patch.status" "$OUT" \
  > "$OUT/summary.md" 2> "$OUT/build.log" || RC=$?
has_text() { [ -s "$1" ] && grep -q '[^[:space:]]' "$1"; }
if ! has_text "$OUT/summary.md" && has_text "$PARTIAL"; then
  { echo "[PARTIAL: the build ended before its final message (exit $RC). These are the notes it kept.]"; echo; cat "$PARTIAL"; } > "$OUT/summary.md"
fi
PRC=125
if [[ -s $STAGE/patch.status ]]; then PRC=$(<"$STAGE/patch.status"); fi
PATCH_OK=0
if [[ $PRC == 0 ]]; then
  mv -- "$STAGE/result.patch" "$OUT/patch.diff"; PATCH_OK=1
  track _verify "$OUT"
else
  echo "outside-build: the patch step exited $PRC" >> "$OUT/patch.log"
fi

# Check the patch against the pristine disposable checkout without applying it.
APPLIES=none NFILES=0
if [ "$PATCH_OK" = 1 ]; then
  if [ ! -s "$OUT/patch.diff" ]; then APPLIES=empty
  else
    crew_git -C "$STAGE/repo" apply --numstat -z -- "$OUT/patch.diff" 2>> "$OUT/patch.log" \
      | python3 -I -c '
import sys
data = sys.stdin.buffer.read().split(b"\0")
out, bad, i = [], 0, 0
while i < len(data):
    rec = data[i]
    if not rec: i += 1; continue
    parts = rec.split(b"\t", 2)
    if len(parts) == 3 and parts[2] == b"":            # a rename: the two paths follow
        paths = [data[i + 1], data[i + 2]]; i += 3
    else:
        paths = [parts[2]] if len(parts) == 3 else []; i += 1
    for p in paths:
        s = p.decode("utf-8", "backslashreplace")
        if ".git" in s.split("/") or s.startswith("/") or ".." in s.split("/"):
            bad += 1; s = "REFUSED " + s
        out.append(s.replace("\n", "\\n"))
sys.stdout.write("\n".join(out) + ("\n" if out else ""))
sys.exit(3 if bad else 0)' > "$OUT/files.txt" && rc2=0 || rc2=$?
    NFILES="$(grep -c . "$OUT/files.txt" || true)"
    if [ "$rc2" = 3 ]; then APPLIES=refused
    elif [[ $rc2 == 0 ]] && crew_git -C "$STAGE/repo" apply --check --binary -- "$OUT/patch.diff" 2>> "$OUT/patch.log"; then APPLIES=yes
    else APPLIES=no; fi
  fi
fi

if ! has_text "$OUT/summary.md" && [ "$NFILES" = 0 ]; then
  [ "$RC" -ne 0 ] || RC=75   # nothing came back, even if the model CLI exited 0
fi
[ "$RC" -ne 0 ] || [ "$PATCH_OK" = 1 ] || RC=5
[[ $APPLIES == yes || $APPLIES == empty || $RC != 0 ]] || RC=5
if [[ $APPLIES == empty && $ALLOW_EMPTY == 0 ]]; then
  echo "crew: build made no changes" >&2
  /usr/bin/python3 -I - "$OUT/summary.md" <<'PY' >&2
import re
import sys

heading = False
with open(sys.argv[1], encoding='utf-8', errors='replace') as summary:
    for raw in summary:
        line = ''.join(c if c.isprintable() else ' ' for c in raw)
        text = line.lstrip(' #*>_`-').rstrip(' *_`')
        if re.fullmatch(r'blockers?:?', text, re.IGNORECASE):
            heading = True
        elif heading and line.lstrip().startswith('#'):
            break
        elif (heading and text) or re.match(r'(?:blockers?|blocked|blocking)[: ]', text, re.IGNORECASE):
            print('crew: worker blocker: ' + text)
            break
PY
  [ "$RC" -ne 0 ] || RC=4
fi
patch_meta=none
if [[ $PATCH_OK == 1 ]]; then patch_meta="$OUT/patch.diff sha256 $(sha256sum "$OUT/patch.diff" | cut -d' ' -f1)"; fi
finish_build "$RC" "$PRC" "$NFILES" "$APPLIES" "$patch_meta"
track _finish "$OUT" "$RC" "$NFILES"
finished=1
P=none; [ "$PATCH_OK" = 0 ] || P="$OUT/patch.diff"
echo "exit=$RC model=$MODEL commit=$SHA patch=$P files=$NFILES applies=$APPLIES summary=$OUT/summary.md dir=$OUT"
exit "$RC"

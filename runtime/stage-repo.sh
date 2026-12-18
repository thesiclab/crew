# Sourced by Crew's caller-side engines. Never copy repository config, remotes,
# hooks, alternates or additional refs into a worker checkout.
crew_git() {
    /usr/bin/env -i PATH=/usr/bin:/bin HOME=/nonexistent LC_ALL=C GIT_CONFIG_NOSYSTEM=1 \
        GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 GIT_ALLOW_PROTOCOL= GIT_NO_LAZY_FETCH=1 \
        GIT_NO_REPLACE_OBJECTS=1 GIT_GRAFT_FILE=/dev/null GIT_ATTR_NOSYSTEM=1 \
        /usr/bin/git -c core.hooksPath=/dev/null -c core.fsmonitor=false \
        -c core.alternateRefsCommand=/bin/false -c advice.graftFileDeprecated=false \
        -c core.attributesFile=/dev/null -c core.pager=cat "$@"
}

stage_repo() (
    local src=$1 sha=$2 dst=$3 format=sha1
    [[ $sha =~ ^([a-f0-9]{40}|[a-f0-9]{64})$ ]] || return 2
    if (( ${#sha} == 64 )); then format=sha256; fi
    crew_git init -q --template= --object-format="$format" -- "$dst" &&
        printf '%s\n' "$sha" | crew_git -C "$src" pack-objects --stdout --revs | \
            crew_git -C "$dst" index-pack --stdin --strict >/dev/null &&
        crew_git -C "$dst" fsck --connectivity-only --no-reflogs --unreachable "$sha" >"$dst/.git/extra-objects" &&
        [[ ! -s $dst/.git/extra-objects ]] &&
        rm -- "$dst/.git/extra-objects" &&
        crew_git -C "$dst" checkout -q --detach "$sha"
)

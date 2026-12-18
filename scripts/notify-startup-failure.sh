#!/usr/bin/env bash
# Detects required workflows that never started on recent pull request runs
# (issue #781).
#
# A required check that cannot start leaves PRs waiting and looks like a slow
# queue. GitHub reports a workflow that failed to start with the conclusion
# `startup_failure`, which the normal scheduled-failure notifier never sees
# because no job ran. This script lists recent pull_request runs of each named
# workflow, flags `startup_failure` conclusions, and opens or updates one
# tracking issue per workflow. When no recent run shows startup_failure it
# comments and closes the open issue.
#
# Usage:
#   notify-startup-failure.sh --workflow NAME [--workflow NAME ...] [--limit N]
#
#   --workflow NAME   required workflow name as GitHub shows it (repeatable)
#   --limit N         how many recent pull_request runs to inspect (default 20)
#
# Environment:
#   GITHUB_REPOSITORY  owner/repo; set by Actions
#   GH_TOKEN           token gh authenticates with; needs actions: read and
#                      issues: write
#
# Exit status: 0 when the check was performed (including nothing to do), 2 on
# usage errors, 1 when a gh call failed. A listing failure never guesses: it
# exits 1 rather than risk opening a duplicate. Run `make test-notify` to
# exercise this script offline against a stubbed gh.

set -u
set -o pipefail

WORKFLOWS=()
LIMIT=20
LABEL="startup-failure"

usage() {
    sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//' >&2
    echo "usage: $0 --workflow NAME [--workflow NAME ...] [--limit N]" >&2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --workflow)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "notify-startup-failure: --workflow needs a name" >&2
                usage
                exit 2
            fi
            WORKFLOWS+=("$2")
            shift 2
            ;;
        --limit)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "notify-startup-failure: --limit needs a number" >&2
                usage
                exit 2
            fi
            LIMIT="$2"
            shift 2
            ;;
        -h|--help) usage; exit 0 ;;
        *) echo "notify-startup-failure: unknown argument $1" >&2; usage; exit 2 ;;
    esac
done

if [ ${#WORKFLOWS[@]} -eq 0 ]; then
    echo "notify-startup-failure: at least one --workflow is required" >&2
    usage
    exit 2
fi
if ! printf '%s' "$LIMIT" | grep -qE '^[1-9][0-9]*$'; then
    echo "notify-startup-failure: --limit must be a positive integer" >&2
    exit 2
fi
if [ -z "${GITHUB_REPOSITORY:-}" ]; then
    echo "notify-startup-failure: GITHUB_REPOSITORY is not set" >&2
    exit 2
fi
if ! command -v gh >/dev/null 2>&1; then
    echo "notify-startup-failure: gh is not on PATH" >&2
    exit 2
fi

REPO="$GITHUB_REPOSITORY"

run_gh() {
    if ! "$@"; then
        echo "notify-startup-failure: gh failed: $*" >&2
        exit 1
    fi
}

# The tracking issue carries a label so it can be found by people as well as by
# title. Label creation is best-effort: a token that cannot manage labels still
# opens the issue, just without one.
if ! gh label create "$LABEL" --repo "$REPO" --force \
        --color "d93f0b" \
        --description "Opened and closed automatically when a required workflow fails to start" >/dev/null 2>&1; then
    LABEL=""
fi

list_recent_runs() {
    gh run list --repo "$REPO" --workflow "$1" --event pull_request \
        --limit "$LIMIT" --json conclusion,url,headBranch,createdAt \
        --template '{{range .}}{{.conclusion}}{{"\t"}}{{.url}}{{"\t"}}{{.headBranch}}{{"\t"}}{{.createdAt}}{{"\n"}}{{end}}'
}

title_for() {
    printf 'Required workflow startup failure: %s' "$1"
}

# The open tracking issues for this workflow, one number per line, oldest first.
list_open_issues() {
    local title=$1
    gh issue list --repo "$REPO" --state open --limit 100 \
        --search "in:title \"$title\"" --json number,title \
        --template '{{range .}}{{.number}}{{"\t"}}{{.title}}{{"\n"}}{{end}}' 2>/dev/null \
        | awk -F'\t' -v want="$title" '$2 == want { print $1 }'
}

body_file="$(mktemp)"
trap 'rm -f "$body_file"' EXIT

for workflow in "${WORKFLOWS[@]}"; do
    title="$(title_for "$workflow")"

    if ! issues="$(list_open_issues "$title")"; then
        echo "notify-startup-failure: could not list the open tracking issues; refusing to risk a duplicate" >&2
        exit 1
    fi

    # Exactly one open issue per workflow. Keep the oldest and close duplicates.
    existing=""
    while IFS= read -r number; do
        [ -n "$number" ] || continue
        if [ -z "$existing" ]; then
            existing="$number"
        else
            echo "notify-startup-failure: closing duplicate tracking issue #$number"
            run_gh gh issue close "$number" --repo "$REPO" --reason "not planned" \
                --comment "Closing as a duplicate: #$existing is the single open tracking issue for this workflow."
        fi
    done <<< "$issues"

    if ! runs="$(list_recent_runs "$workflow")"; then
        echo "notify-startup-failure: could not list recent runs of $workflow" >&2
        exit 1
    fi

    failures="$(printf '%s\n' "$runs" | awk -F'\t' '$1 == "startup_failure"')"

    if [ -z "$failures" ]; then
        if [ -n "$existing" ]; then
            printf 'Recent pull_request runs of `%s` no longer show `startup_failure`. Closing this tracking issue.\n' "$workflow" >"$body_file"
            run_gh gh issue comment "$existing" --repo "$REPO" --body-file "$body_file"
            run_gh gh issue close "$existing" --repo "$REPO" --reason completed
            echo "notify-startup-failure: closed issue #$existing; $workflow starts normally again"
        else
            echo "notify-startup-failure: no startup_failure for $workflow; nothing to do"
        fi
        continue
    fi

    count=$(printf '%s\n' "$failures" | grep -c . || true)
    if [ -n "$existing" ]; then
        {
            printf 'Another recent pull_request run of `%s` shows `startup_failure`. It still cannot start.\n\n' "$workflow"
            printf 'Recent startup failures (%s):\n\n' "$count"
            while IFS=$'\t' read -r _ url branch created; do
                [ -n "$url" ] || continue
                printf -- '- Branch `%s` — %s (created %s)\n' "$branch" "$url" "$created"
            done <<< "$failures"
            printf '\n_Updated automatically by `scripts/notify-startup-failure.sh`._\n'
        } >"$body_file"
        run_gh gh issue comment "$existing" --repo "$REPO" --body-file "$body_file"
        echo "notify-startup-failure: updated issue #$existing for $workflow"
    else
        {
            printf 'The required workflow `%s` shows `startup_failure` on recent pull_request runs. A `startup_failure` means GitHub could not start the workflow, so its required checks never appear and PRs wait for a check that will not run.\n\n' "$workflow"
            printf 'Recent startup failures (%s):\n\n' "$count"
            while IFS=$'\t' read -r _ url branch created; do
                [ -n "$url" ] || continue
                printf -- '- Branch `%s` — %s (created %s)\n' "$branch" "$url" "$created"
            done <<< "$failures"
            printf '\nFix the workflow definition on the default branch, then re-run the affected PR check. This issue is updated on each detection and closed when recent runs no longer show `startup_failure`.\n\n_Opened automatically by `scripts/notify-startup-failure.sh`; it pages no one._\n'
        } >"$body_file"
        create_args=(issue create --repo "$REPO" --title "$title" --body-file "$body_file")
        if [ -n "$LABEL" ]; then
            create_args+=(--label "$LABEL")
        fi
        run_gh gh "${create_args[@]}"
        echo "notify-startup-failure: opened the tracking issue for $workflow"
    fi
done

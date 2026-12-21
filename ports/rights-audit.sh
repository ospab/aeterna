#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Turn a guest's "rights log PROGRAM" into candidates for a port recipe.
set -euo pipefail

usage() {
    printf 'Usage: bash ports/rights-audit.sh PROGRAM LOGFILE [GUEST_HOME]\n'
    printf 'Use - for LOGFILE to read the guest rights log from stdin.\n'
}

if [[ "${1:-}" == --help ]]; then usage; exit 0; fi
if (( $# < 2 || $# > 3 )); then usage >&2; exit 2; fi
program=$1
log=$2
home=${3:-}
if [[ -n "$home" && ( "$home" != /home/* || "$home" == */ ) ]]; then
    printf 'GUEST_HOME must be an absolute home path without a trailing slash.\n' >&2
    exit 2
fi
if [[ "$log" != - ]]; then exec < "$log"; fi

declare -A allowed=() refused=()
entry='^\[[[:blank:]]*[0-9]+s\][[:blank:]]+(allowed|refused)[[:blank:]]+([^:]+): (.*)$'
repetitions='^(.*)  \([0-9]+ times\)$'
while IFS= read -r line || [[ -n "$line" ]]; do
    line=${line%$'\r'}
    [[ "$line" =~ $entry && "${BASH_REMATCH[2]}" == "$program" ]] || continue
    decision=${BASH_REMATCH[1]}
    event=${BASH_REMATCH[3]}
    if [[ "$event" =~ $repetitions ]]; then event=${BASH_REMATCH[1]}; fi
    case "$event" in
        'use the network') right=net ;;
        'control other programs') right=processes ;;
        'connect to '*) right="net ${event#connect to }" ;;
        'read /'*) right=$event ;;
        'change /'*) right="write ${event#change }" ;;
        *) continue ;;
    esac
    if [[ -n "$home" && ( "$right" == "read $home/"* || "$right" == "write $home/"* ) ]]; then
        right="${right%% *} ~${right#* "$home"}"
    fi
    if [[ "$decision" == allowed ]]; then allowed["$right"]=1; else refused["$right"]=1; fi
done

if (( ${#allowed[@]} == 0 && ${#refused[@]} == 0 )); then
    printf 'No permission events for %s in this log.\n' "$program" >&2
    exit 1
fi

printf 'RIGHTS=('
if (( ${#allowed[@]} > 0 )); then
    while IFS= read -r right; do
        case "$right" in
            'read '*) [[ -n "${allowed["write ${right#read }"]:-}" ]] && continue ;;
            'net '*) [[ -n "${allowed[net]:-}" ]] && continue ;;
        esac
        printf ' %q' "$right"
    done < <(printf '%s\n' "${!allowed[@]}" | LC_ALL=C sort)
    printf ' '
fi
printf ')\n'
if (( ${#refused[@]} > 0 )); then
    printf 'Refused operations to review:\n' >&2
    printf '  %s\n' "${!refused[@]}" | LC_ALL=C sort >&2
fi

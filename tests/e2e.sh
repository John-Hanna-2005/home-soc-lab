#!/usr/bin/env bash
# Starts a fresh lab, runs each simulated attack and checks which alerts fire.
# Needs `soclab` on the PATH. Deletes the lab's stored logs before and after.
set -euo pipefail
cd "$(dirname "$0")/.."
compose=(docker compose -p soclab-test)
cleanup() { "${compose[@]}" --profile attack down -v -t 1 --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT

wait_for() {
    for _ in $(seq 60); do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 1
    done
    echo "timed out: $*" >&2
    "${compose[@]}" logs --tail 30 >&2
    return 1
}
events() {
    curl -fsS -G http://127.0.0.1:3100/loki/api/v1/query \
        --data-urlencode 'query=sum(count_over_time({job=~"sshd|nginx"}[10m]))' |
        python3 -c 'import json,sys; r=json.load(sys.stdin)["data"]["result"]; print(r[0]["value"][1] if r else 0)'
}
has_events() { [ "$(events)" -ge "$1" ]; }

# scenario NAME EVENTS EXPECTED-ALERT... Starts from empty logs each time.
scenario() {
    local name=$1 count=$2 output
    shift 2
    cleanup
    "${compose[@]}" up -d --quiet-pull target web collector loki >/dev/null 2>&1
    wait_for curl -fsS http://127.0.0.1:3100/ready
    "${compose[@]}" run --rm attacker "$name" >/dev/null 2>&1
    wait_for has_events "$count"
    output=$(soclab detect) && code=0 || code=$?
    echo "== $name"
    echo "$output"
    [ "$code" -eq $(($# > 0)) ] || { echo "FAIL: exit code $code"; return 1; }
    [ "$(grep -c '^\[' <<<"$output")" -eq $# ] || { echo "FAIL: expected $# alerts"; return 1; }
    for alert in "$@"; do
        grep -qF "$alert" <<<"$output" || { echo "FAIL: missing $alert"; return 1; }
    done
}

"${compose[@]}" --profile attack build --quiet
"${compose[@]}" run --rm --no-deps -T collector test /etc/vector/vector.yaml
scenario typo 3
scenario brute-force 12 "SSH Brute Force" "SSH Login After Brute Force"
# The same two kinds of event the other way round: the login comes first.
scenario old-password 13 "SSH Brute Force"
scenario password-spray 8 "SSH Password Spraying"
scenario browse 6
scenario forged-request 20
scenario path-scan 20 "Web Path Scanning"
echo "all scenarios passed"

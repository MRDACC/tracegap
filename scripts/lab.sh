#!/bin/sh
# TraceGap lab control: scripts/lab.sh up <naive|hardened|lsm> | down
# SPDX-License-Identifier: GPL-3.0-only
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
compose="$root/deploy/docker-compose.yml"
image=${TETRAGON_IMAGE:-quay.io/cilium/tetragon:v1.8.0}
logs="$root/tmp/tetragon"
name=tracegap-tetragon

usage() {
    echo "usage: $0 up <naive|hardened|lsm> | down" >&2
    exit 2
}

case ${1:-} in
down)
    docker compose -f "$compose" down
    ;;
up)
    profile=${2:-}
    case $profile in
    naive | hardened) ;;
    lsm)
        grep -qw bpf /sys/kernel/security/lsm || {
            echo "error: BPF LSM is not enabled (add bpf to the lsm= kernel parameter)" >&2
            exit 1
        }
        ;;
    *) usage ;;
    esac
    # Created here so the directory belongs to the user, not to the container.
    mkdir -p "$logs"
    docker compose -f "$compose" down >/dev/null 2>&1 || true
    # Tetragon keeps the mode of an existing log (possibly root-only): start from a clean slate.
    docker run --rm -v "$logs:/logs" --entrypoint sh "$image" -c 'rm -f /logs/tetragon*.log'
    TETRAGON_POLICY_DIR="../policies/$profile" docker compose -f "$compose" up -d
    i=0
    until docker logs "$name" 2>&1 | grep -q "Listening for events"; do
        i=$((i + 1))
        if [ "$i" -ge 90 ] || [ "$(docker inspect -f '{{.State.Running}}' "$name")" != true ]; then
            docker logs "$name" 2>&1 | grep -E "level=(error|fatal)" >&2 || true
            echo "error: Tetragon did not start with the $profile policies" >&2
            exit 1
        fi
        sleep 1
    done
    echo "Tetragon ready ($profile policies). Events: tmp/tetragon/tetragon.log"
    ;;
*)
    usage
    ;;
esac

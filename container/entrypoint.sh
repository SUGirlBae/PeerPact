#!/bin/sh
#
# Container entrypoint for both shipped roles.
#
# The image has two binaries and one data volume, so the only decision to make
# here is which binary runs. That decision is taken from `PEERPACT_ROLE` (set by
# the Dockerfile stage) or from `$1` (set by `CMD`), and it is validated before
# `exec` so a misconfigured deployment fails loudly at start instead of looping
# inside a restart policy.
#
# `exec` is deliberate: the binary becomes PID 1, so `docker stop` sends SIGTERM
# straight to it and SQLite gets its chance to checkpoint the WAL.

set -eu

NODE_BIN=/usr/local/bin/peerpact-node
RELAY_BIN=/usr/local/bin/peerpact-relay

# Exit codes follow sysexits(3): 64 = usage error, 78 = configuration error.
EX_USAGE=64
EX_CONFIG=78

log() {
    printf 'peerpact-entrypoint: %s\n' "$*" >&2
}

# `$1` wins over the environment: `CMD` is the more specific instruction, and the
# env var is the stage default. A role token is consumed here so it is not passed
# on to the binary as a stray argument; anything after it is forwarded verbatim.
role="${PEERPACT_ROLE:-}"
if [ "$#" -gt 0 ]; then
    case "$1" in
        node | relay)
            role="$1"
            shift
            ;;
    esac
fi

if [ -z "$role" ]; then
    log "PEERPACT_ROLE is not set and no role argument was given."
    log "Set PEERPACT_ROLE to 'node' or 'relay' (the shipped stages do this for you)."
    exit "$EX_USAGE"
fi

case "$role" in
    node)
        binary="$NODE_BIN"
        ;;
    relay)
        binary="$RELAY_BIN"
        ;;
    *)
        log "unknown PEERPACT_ROLE '$role'; expected 'node' or 'relay'."
        exit "$EX_USAGE"
        ;;
esac

data_dir="${PEERPACT_DATA_DIR:-/data}"

if [ ! -d "$data_dir" ]; then
    log "PEERPACT_DATA_DIR '$data_dir' does not exist."
    log "Mount a volume there, e.g. -v peerpact-data:/data."
    exit "$EX_CONFIG"
fi

if [ ! -w "$data_dir" ]; then
    log "PEERPACT_DATA_DIR '$data_dir' is not writable by uid $(id -u)."
    log "The shipped image runs as 10001:10001; chown the volume to that uid:gid."
    exit "$EX_CONFIG"
fi

if [ ! -x "$binary" ]; then
    log "expected binary '$binary' is missing or not executable."
    exit "$EX_CONFIG"
fi

log "starting role=$role data_dir=$data_dir"
exec "$binary" "$@"

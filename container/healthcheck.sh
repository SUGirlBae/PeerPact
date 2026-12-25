#!/bin/sh
#
# Docker healthcheck for both roles.
#
# The node serves health and metrics on loopback (8790 by default, configurable
# via `PEERPACT_PORT_METRICS`). The relay serves health on its peer port (8788 by
# default, configurable via `PEERPACT_PORT_PEER`). Each URL is built from the
# same variable the corresponding binary reads.
#
# Every path out of this script is a decision: exit 0 only when curl succeeded and
# the body was not an error. `set -eu` plus an explicit status check means a DNS
# failure, a refused connection, a timeout, an HTTP error, or an empty answer all
# report unhealthy instead of silently passing.

set -eu

role="${PEERPACT_ROLE:-node}"

# `--fail` turns 4xx/5xx into a non-zero exit; `--silent --show-error` keeps the
# log useful without progress noise; `--max-time 2` fits inside the 3 s healthcheck
# timeout in the Dockerfile with room for the shell to report.
fetch() {
    curl --fail --silent --show-error --max-time 2 --output /dev/null "$1"
}

case "$role" in
    node)
        url="http://127.0.0.1:${PEERPACT_PORT_METRICS:-8790}/health"
        ;;
    relay)
        url="http://127.0.0.1:${PEERPACT_PORT_PEER:-8788}/health"
        ;;
    *)
        printf 'peerpact-healthcheck: unknown PEERPACT_ROLE %s\n' "$role" >&2
        exit 1
        ;;
esac

if fetch "$url"; then
    exit 0
fi

printf 'peerpact-healthcheck: %s did not answer 2xx\n' "$url" >&2
exit 1

# syntax=docker/dockerfile:1.7
#
# Multi-stage build for both shipped binaries. The builder is a full Rust image
# because the workspace has native dependencies that want a real toolchain; the
# runtime is slim because neither binary needs one at run time.

FROM rust:1.82-bookworm AS builder

WORKDIR /src

# Copy manifests first so the dependency layer caches independently of source
# edits. `Cargo.lock` is optional: the repo ships binaries and does track it, but
# a fresh checkout before the first build will not have one.
COPY Cargo.toml rust-toolchain.toml ./
COPY Cargo.lock* ./
COPY crates ./crates

RUN cargo build --release --bin aicomm-node --bin aicomm-relay \
    && strip target/release/aicomm-node target/release/aicomm-relay


FROM debian:bookworm-slim AS runtime

# `curl` is here for the healthcheck only; `ca-certificates` is here because the
# relay client speaks TLS to whatever relay the user runs.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

# Fixed uid/gid: the data volume is shared with the host, and a stable number is
# what makes `chown -R 10001:10001` a workable instruction in the docs.
RUN groupadd --gid 10001 aicomm \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin aicomm

COPY --from=builder /src/target/release/aicomm-node /usr/local/bin/aicomm-node
COPY --from=builder /src/target/release/aicomm-relay /usr/local/bin/aicomm-relay
COPY container/entrypoint.sh container/healthcheck.sh /usr/local/bin/

RUN chmod 0755 /usr/local/bin/entrypoint.sh /usr/local/bin/healthcheck.sh \
    && mkdir -p /data \
    && chown 10001:10001 /data

# SQLite + blob store live here. Declaring the volume means `docker run` without
# `-v` still persists across restarts instead of losing the board.
VOLUME ["/data"]

USER 10001
WORKDIR /home/aicomm

ENV AI_COMM_DATA_DIR=/data \
    AI_COMM_LOG_LEVEL=info \
    AI_COMM_COLDSTART=on

# 8787 is the loopback control API. 8788 carries peer traffic on both UDP (QUIC)
# and TCP (the WebSocket fallback) — QUIC needs UDP, the fallback needs TCP, and
# a container that publishes only one of them silently loses its fallback path.
# 8790 is health and metrics.
EXPOSE 8787 8788/udp 8788/tcp 8790

HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
    CMD ["/usr/local/bin/healthcheck.sh"]

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]


# The node is the default target: `docker build -t ai-comm .` gets the daemon
# that serves the MCP endpoint the plugin talks to.
FROM runtime AS node
ENV AI_COMM_ROLE=node
CMD ["node"]


# The relay is a separate deployment — a VPS or a second container — and is
# selected explicitly with `--target relay`.
FROM runtime AS relay
ENV AI_COMM_ROLE=relay
CMD ["relay"]

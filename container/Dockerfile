# syntax=docker/dockerfile:1.7
#
# Multi-stage build for both shipped binaries. The builder is a full Rust image
# because the workspace has native dependencies that want a real toolchain; the
# runtime is slim because neither binary needs one at run time.
#
# Why the builder is pinned to 1.88 and not the 1.82 in `Cargo.toml`:
#
# 1.82 is the *language* floor this code is written to, but it is not the floor
# the locked dependency graph needs. `Cargo.lock` pulls `icu_*` 2.4.0 through
# `url` <- `reqwest`, and those declare `rust-version = 1.88`. Building the
# image on 1.82 fails in the dependency tree, not in our code, which is a
# confusing failure to debug from a `docker build` log. 1.88 is the highest MSRV
# anywhere in the lock file, so it is the lowest version that can build this
# tree at all.
#
# `RUSTUP_TOOLCHAIN` is set explicitly because `rust-toolchain.toml` declares
# `channel = "stable"`. Inside a versioned image that would make rustup download
# a *different* compiler over the network mid-build: slow, non-reproducible, and
# it means the image is not actually the version its tag claims. The env var has
# higher precedence than the toolchain file, so the build uses exactly the toolchain
# the image ships.

FROM rust:1.88-bookworm AS builder

# Pins the compiler this image was built with, over `rust-toolchain.toml`'s
# floating `stable`. Change this and the `FROM` tag together or not at all.
ENV RUSTUP_TOOLCHAIN=1.88

WORKDIR /src

# Copy manifests first so the dependency layer caches independently of source
# edits. `Cargo.lock` is what makes the build reproducible — it is tracked, and
# `--locked` below refuses to silently re-resolve if it ever drifts.
COPY Cargo.toml rust-toolchain.toml ./
COPY Cargo.lock* ./
COPY crates ./crates
# `crates/peerpact-node/src/server.rs` embeds these four assets at compile time
# via `include_str!("../../../plugin/sidecars/peer_ui/...")`.
COPY plugin/sidecars/peer_ui/index.html \
     plugin/sidecars/peer_ui/styles.css \
     plugin/sidecars/peer_ui/hive.js \
     plugin/sidecars/peer_ui/app.js \
     ./plugin/sidecars/peer_ui/

RUN cargo build --release --locked --bin peerpact-node --bin peerpact-relay \
    && strip target/release/peerpact-node target/release/peerpact-relay


FROM debian:bookworm-slim AS runtime

# `curl` is here for the healthcheck only; `ca-certificates` is here because the
# relay client speaks TLS to whatever relay the user runs.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

# Fixed uid/gid: the data volume is shared with the host, and a stable number is
# what makes `chown -R 10001:10001` a workable instruction in the docs.
RUN groupadd --gid 10001 peerpact \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin peerpact

COPY --from=builder /src/target/release/peerpact-node /usr/local/bin/peerpact-node
COPY --from=builder /src/target/release/peerpact-relay /usr/local/bin/peerpact-relay
COPY container/entrypoint.sh container/healthcheck.sh /usr/local/bin/

RUN chmod 0755 /usr/local/bin/entrypoint.sh /usr/local/bin/healthcheck.sh \
    && mkdir -p /data \
    && chown 10001:10001 /data

# SQLite + blob store live here. Declaring the volume means `docker run` without
# `-v` still persists across restarts instead of losing the board.
VOLUME ["/data"]

USER 10001
WORKDIR /home/peerpact

ENV PEERPACT_DATA_DIR=/data \
    PEERPACT_LOG_LEVEL=info

# 8787 is the loopback control API. 8788/tcp carries direct length-prefixed
# peer TCP on `peerpact-node` and plain HTTP/WebSocket on `peerpact-relay`
# (QUIC is deliberately absent under `#![forbid(unsafe_code)]`; terminate TLS
# externally for public relay traffic). 8790 is health and metrics.
EXPOSE 8787 8788/tcp 8790

HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
    CMD ["/usr/local/bin/healthcheck.sh"]

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]


# The node is the default target: `docker build -t peerpact .` gets the daemon
# that serves the MCP endpoint the plugin talks to.
FROM runtime AS node
ENV PEERPACT_ROLE=node
CMD ["node"]


# The relay is a separate deployment — a VPS or a second container — and is
# selected explicitly with `--target relay`.
FROM runtime AS relay
ENV PEERPACT_ROLE=relay
CMD ["relay"]

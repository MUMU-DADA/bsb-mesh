# syntax=docker/dockerfile:1

ARG RUST_IMAGE=rust:1-slim-bookworm
ARG RUNTIME_IMAGE=debian:bookworm-slim

# ------------------------------------------------------------------------------
# Stage 1: Release builder (pure Rust + bundled SQLite + pure-Rust Postgres)
# ------------------------------------------------------------------------------
FROM ${RUST_IMAGE} AS builder

# Pass `--build-arg CARGO_NO_DEFAULT_FEATURES=1` for a pure-SQLite binary without Postgres.
ARG CARGO_NO_DEFAULT_FEATURES=0

RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# Pre-compile third-party dependencies for fast incremental rebuilds.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src networks \
    && printf 'fn main() {}\n' > src/main.rs \
    && touch src/lib.rs networks/mainnet.toml \
    && if [ "${CARGO_NO_DEFAULT_FEATURES}" = "1" ]; then \
         cargo build --release --locked --no-default-features --bin bsb-mesh; \
       else \
         cargo build --release --locked --bin bsb-mesh; \
       fi \
    && rm -rf src networks \
         target/release/bsb-mesh* \
         target/release/deps/bsb_mesh* \
         target/release/deps/libbsb_mesh* \
         target/release/.fingerprint/bsb-mesh-*

# Copy real source + embedded mainnet network definition and compile final binary.
COPY src ./src
COPY networks/mainnet.toml ./networks/mainnet.toml
COPY config.example.toml ./config.example.toml

RUN touch src/main.rs src/lib.rs \
    && if [ "${CARGO_NO_DEFAULT_FEATURES}" = "1" ]; then \
      cargo build --release --locked --no-default-features --bin bsb-mesh; \
    else \
      cargo build --release --locked --bin bsb-mesh; \
    fi

# ------------------------------------------------------------------------------
# Stage 2: Minimal non-root runtime image
# ------------------------------------------------------------------------------
FROM ${RUNTIME_IMAGE} AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 --system bsb-mesh \
    && useradd --uid 10001 --gid 10001 --system --home-dir /data --shell /usr/sbin/nologin bsb-mesh \
    && mkdir -p /data /usr/share/bsb-mesh \
    && chown -R bsb-mesh:bsb-mesh /data

COPY --from=builder /src/target/release/bsb-mesh /usr/local/bin/bsb-mesh
COPY --from=builder /src/config.example.toml /usr/share/bsb-mesh/config.example.toml

# Drop privileges automatically via util-linux `setpriv` (no extra packages):
# - When started as root (default for bind-mounts / fresh named volumes), fix `/data` ownership
#   and immediately exec `bsb-mesh` as UID/GID 10001 with cleared supplementary groups.
# - When started with `--user 10001:10001` (e.g. Kubernetes `runAsNonRoot`), skip chown and exec directly.
RUN printf '%s\n' \
      '#!/bin/sh' \
      'set -eu' \
      'export HOME=/data' \
      'export SQLITE_TMPDIR="${SQLITE_TMPDIR:-/data}"' \
      'export BSB_INIT_LISTEN="${BSB_INIT_LISTEN:-0.0.0.0:9876}"' \
      'export BSB_INIT_DATA_DIR="${BSB_INIT_DATA_DIR:-/data}"' \
      'if [ "$(id -u)" = "0" ]; then' \
      '    mkdir -p /data' \
      '    chown bsb-mesh:bsb-mesh /data 2>/dev/null || true' \
      '    find /data -maxdepth 2 ! -user 10001 -exec chown bsb-mesh:bsb-mesh {} + 2>/dev/null || true' \
      '    exec setpriv --reuid=10001 --regid=10001 --clear-groups /usr/local/bin/bsb-mesh "$@"' \
      'fi' \
      'exec /usr/local/bin/bsb-mesh "$@"' \
      > /usr/local/bin/docker-entrypoint.sh \
    && chmod 0755 /usr/local/bin/docker-entrypoint.sh

WORKDIR /data
VOLUME ["/data"]
EXPOSE 9876

# Uses `/api/status` (liveness) so newly joining nodes waiting for pinned peers are not restarted.
# Point external load balancers at `/api/ready` for traffic readiness.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["curl", "-sf", "http://127.0.0.1:9876/api/status"]

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["serve", "--config", "/data/config.toml"]

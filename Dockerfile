# syntax=docker/dockerfile:1

ARG RUST_IMAGE=rust:1-slim-bookworm
ARG RUNTIME_IMAGE=debian:bookworm-slim
# Pinned official static cloudflared image (override with `--build-arg CLOUDFLARED_IMAGE=...`).
ARG CLOUDFLARED_IMAGE=cloudflare/cloudflared:2026.12.0

# ------------------------------------------------------------------------------
# Stage 0: Official Cloudflare Tunnel static binary (active only when CLOUDFLARE_TUNNEL_TOKEN is set)
# ------------------------------------------------------------------------------
FROM ${CLOUDFLARED_IMAGE} AS cloudflared-bin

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
COPY --from=cloudflared-bin /usr/local/bin/cloudflared /usr/local/bin/cloudflared
COPY scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

# Build-time binary + target-architecture + POSIX shell syntax verification:
# - When CLOUDFLARE_TUNNEL_TOKEN is unset: zero-overhead direct `exec /usr/local/bin/bsb-mesh "$@"`.
# - When CLOUDFLARE_TUNNEL_TOKEN (and optional BSB_PUBLIC_URL) is set on `serve`: drops privileges to
#   UID/GID 10001, auto-configures loopback trusted_proxies + client_ip_header="cf-connecting-ip",
#   and supervises `cloudflared tunnel --no-autoupdate --edge-ip-version 4 --protocol http2 run`
#   in the background with auto-reconnect (never terminating `bsb-mesh` on tunnel drops).
RUN chmod 0755 /usr/local/bin/cloudflared /usr/local/bin/docker-entrypoint.sh \
    && /usr/local/bin/cloudflared --version \
    && sh -n /usr/local/bin/docker-entrypoint.sh

WORKDIR /data
VOLUME ["/data"]
EXPOSE 9876

# Uses `/api/status` (liveness) so newly joining nodes waiting for pinned peers are not restarted.
# Point external load balancers at `/api/ready` for traffic readiness.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["curl", "-sf", "http://127.0.0.1:9876/api/status"]

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["serve", "--config", "/data/config.toml"]

# syntax=docker/dockerfile:1

# ── Build ─────────────────────────────────────────────────────────────────────
# The context is the root of the repository, the Cargo workspace:
#   docker build -f quic-tunnel/Dockerfile --target server .
FROM rust:1.94.0-slim-bookworm AS build

WORKDIR /app

RUN apt-get update && \
    apt-get install -y --no-install-recommends pkg-config && \
    rm -rf /var/lib/apt/lists/*

COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target,id=quic-tunnel-target \
    cargo build --release --locked -p tunnel-relay -p tunnel-cli && \
    mkdir -p /out && cp target/release/server target/release/client /out/

# ── Server ────────────────────────────────────────────────────────────────────
FROM debian:bookworm-slim AS server

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*

COPY --from=build /out/server /usr/local/bin/server
COPY quic-tunnel/docker/server-entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# /data holds the ACME account credentials JSON (persisted via volume)
VOLUME /data
WORKDIR /data

# 443/tcp  — public port (user connections) + TLS-ALPN-01 challenges
# 4433/udp — QUIC (agent connections)
# 4433/tcp — HTTP/2 (agent connections)
EXPOSE 443/tcp 4433/udp 4433/tcp

ENTRYPOINT ["/entrypoint.sh"]

# ── Client ────────────────────────────────────────────────────────────────────
FROM debian:bookworm-slim AS client

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*

COPY --from=build /out/client /usr/local/bin/client
COPY quic-tunnel/docker/client-entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# /data holds client.key (the persistent keypair — determines client_id)
# and optionally cert.pem (pre-issued LE cert, set CERT_PEM_PATH=/data/cert.pem)
VOLUME /data
WORKDIR /data

ENTRYPOINT ["/entrypoint.sh"]

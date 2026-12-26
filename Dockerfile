# syntax=docker/dockerfile:1

# TechnitiumDNSRust (tdns) container image.
#
# Multi-arch: linux/amd64 and linux/arm64. Buildx builds each platform on that
# platform (QEMU emulation when the host differs), so no cross toolchain is
# required:
#
#   docker buildx build --platform linux/amd64,linux/arm64 -t tdns .
#
# The server runs as uid/gid 10001. Docker normally allows non-root processes to
# bind port 53 (net.ipv4.ip_unprivileged_port_start=0), so no capability is
# needed. If your runtime restricts privileged ports, set
# `--sysctl net.ipv4.ip_unprivileged_port_start=0`, or make tdns listen on a
# high port and map it (TDNS_LISTEN=0.0.0.0:5353 with -p 53:5353/udp).

FROM rust:1.100-bookworm AS builder

WORKDIR /src

# aws-lc-rs (rustls' default crypto provider) builds AWS-LC with CMake.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends cmake; \
    rm -rf /var/lib/apt/lists/*

# 1) Manifests and lockfile first: this layer stays cached until a Cargo.toml
#    or Cargo.lock changes. rust-toolchain.toml is deliberately not copied;
#    the builder image pins the toolchain.
COPY Cargo.toml Cargo.lock ./
COPY crates/tdns/Cargo.toml crates/tdns/
COPY crates/tdns-api/Cargo.toml crates/tdns-api/
COPY crates/tdns-app-abi/Cargo.toml crates/tdns-app-abi/
COPY crates/tdns-app-autoptr/Cargo.toml crates/tdns-app-autoptr/
COPY crates/tdns-app-example/Cargo.toml crates/tdns-app-example/
COPY crates/tdns-app-nodata/Cargo.toml crates/tdns-app-nodata/
COPY crates/tdns-app-whatismydns/Cargo.toml crates/tdns-app-whatismydns/
COPY crates/tdns-app-wildip/Cargo.toml crates/tdns-app-wildip/
COPY crates/tdns-core/Cargo.toml crates/tdns-core/
COPY crates/tdns-proto/Cargo.toml crates/tdns-proto/
COPY xtask/Cargo.toml xtask/

# 2) Dummy sources so the workspace resolves and the whole dependency graph
#    compiles before the real code is copied in.
RUN set -eux; \
    mkdir -p crates/tdns/src crates/tdns-api/src crates/tdns-app-abi/src crates/tdns-app-autoptr/src crates/tdns-app-example/src crates/tdns-app-nodata/src crates/tdns-app-whatismydns/src crates/tdns-app-wildip/src crates/tdns-core/src crates/tdns-proto/src xtask/src; \
    mkdir -p crates/tdns-core/benches; \
    echo 'fn main() {}' > crates/tdns/src/main.rs; \
    echo 'fn main() {}' > xtask/src/main.rs; \
    echo 'fn main() {}' > crates/tdns-core/benches/hot_paths.rs; \
    : > crates/tdns-api/src/lib.rs; \
    : > crates/tdns-app-abi/src/lib.rs; \
    : > crates/tdns-app-autoptr/src/lib.rs; \
    : > crates/tdns-app-example/src/lib.rs; \
    : > crates/tdns-app-nodata/src/lib.rs; \
    : > crates/tdns-app-whatismydns/src/lib.rs; \
    : > crates/tdns-app-wildip/src/lib.rs; \
    : > crates/tdns-core/src/lib.rs; \
    : > crates/tdns-proto/src/lib.rs; \
    cargo build --locked --release -p tdns --bin tdns

# 3) Real sources. Only this layer is rebuilt for normal code changes.
#    COPY can preserve older mtimes, so touch the sources to make sure Cargo
#    does not reuse the dummy build artifacts.
COPY crates ./crates

RUN set -eux; \
    find crates -name '*.rs' -exec touch {} +; \
    cargo build --locked --release -p tdns --bin tdns; \
    mkdir -p /out; \
    cp target/release/tdns /out/tdns

# Binary export stage used by the release workflow:
#   docker buildx build --platform linux/arm64 --target binary --output type=local,dest=out .
# It is declared before `runtime` so a plain `docker build .` still produces
# the runnable server image.
FROM scratch AS binary
COPY --from=builder /out/tdns /tdns

FROM debian:bookworm-slim AS runtime

ARG VERSION=dev
ARG REVISION=unknown

LABEL org.opencontainers.image.title="tdns" \
      org.opencontainers.image.description="TechnitiumDNSRust DNS server" \
      org.opencontainers.image.source="https://github.com/GABRYCA/DnsServerRust" \
      org.opencontainers.image.url="https://github.com/GABRYCA/DnsServerRust" \
      org.opencontainers.image.licenses="GPL-3.0-or-later" \
      org.opencontainers.image.vendor="TechnitiumDNSRust contributors" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

# ca-certificates is needed for HTTPS block lists and DNS-over-TLS/HTTPS
# upstreams.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates; \
    rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    groupadd --system --gid 10001 tdns; \
    useradd --system --uid 10001 --gid tdns --home-dir /etc/tdns --shell /usr/sbin/nologin tdns

# Seed configuration. A named volume mounted at /etc/tdns is initialised with
# this file on first use; every TDNS_* environment variable overrides it.
RUN set -eux; \
    mkdir -p /etc/tdns/zones /var/log/tdns; \
    printf '%s\n' \
      '# tdns configuration. See docs/OPERATIONS.md; TDNS_* env vars override this file.' \
      '[server]' \
      'domain = "dns-server"' \
      'listen = ["0.0.0.0:53", "[::]:53"]' \
      '' \
      '[api]' \
      'enabled = true' \
      'listen = "0.0.0.0:5380"' \
      'auth_file = "/etc/tdns/auth.json"' \
      '' \
      '[zones]' \
      'dir = "/etc/tdns/zones"' \
      '' \
      '[logging]' \
      'level = "info"' \
      'console = true' \
      > /etc/tdns/tdns.toml; \
    chown -R tdns:tdns /etc/tdns /var/log/tdns

COPY --from=builder /out/tdns /usr/local/bin/tdns

USER tdns
WORKDIR /etc/tdns

# 53/udp + 53/tcp: DNS. 5380/tcp: HTTP API and web console.
EXPOSE 53/udp
EXPOSE 53/tcp
EXPOSE 5380/tcp

STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["tdns", "healthcheck", "--url", "http://127.0.0.1:5380/health"]

ENTRYPOINT ["/usr/local/bin/tdns", "serve", "--config", "/etc/tdns/tdns.toml"]

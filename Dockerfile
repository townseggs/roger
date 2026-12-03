# syntax=docker/dockerfile:1.7

FROM rust:1.85-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        cmake \
        perl \
        pkg-config \
        protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .
RUN mkdir -p /out-dirs/var/run/roger /out-dirs/var/lib/roger \
    && chown -R 65532:65532 /out-dirs/var/run/roger /out-dirs/var/lib/roger

FROM builder AS control-build
RUN --mount=type=cache,id=roger-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=roger-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=roger-target-control,target=/src/target \
    cargo build --release --locked -p roger-cli \
        --no-default-features --features control \
    && install -D target/release/roger /out/roger \
    && ! ldd /out/roger | grep -E 'libssl|libcrypto'

FROM builder AS proxy-build
RUN --mount=type=cache,id=roger-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=roger-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=roger-target-proxy,target=/src/target \
    cargo build --release --locked -p roger-cli \
        --no-default-features --features proxy,vendored-openssl \
    && install -D target/release/roger /out/roger \
    && ! ldd /out/roger | grep -E 'libssl|libcrypto'

FROM builder AS standalone-build
RUN --mount=type=cache,id=roger-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=roger-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=roger-target-standalone,target=/src/target \
    cargo build --release --locked -p roger-cli \
        --no-default-features --features control,proxy,vendored-openssl \
    && install -D target/release/roger /out/roger \
    && ! ldd /out/roger | grep -E 'libssl|libcrypto'

FROM gcr.io/distroless/cc-debian12:nonroot AS runtime-base
COPY --from=builder --chown=65532:65532 /out-dirs/var /var
ENTRYPOINT ["/usr/local/bin/roger"]

FROM runtime-base AS control
COPY --from=control-build --chown=65532:65532 /out/roger /usr/local/bin/roger
CMD ["control", "--listen", "tcp://0.0.0.0:50051"]

FROM runtime-base AS proxy
COPY --from=proxy-build --chown=65532:65532 /out/roger /usr/local/bin/roger
CMD ["proxy", "--control-endpoint", "tcp://127.0.0.1:50051", "--listen", "0.0.0.0:8080"]

FROM runtime-base AS standalone
COPY --from=standalone-build --chown=65532:65532 /out/roger /usr/local/bin/roger
CMD ["standalone"]


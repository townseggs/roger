# syntax=docker/dockerfile:1.7

FROM rust:1.85-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        cmake \
        libssl-dev \
        perl \
        pkg-config \
        protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

FROM builder AS control-build
RUN --mount=type=cache,id=roger-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=roger-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=roger-target-control,target=/src/target \
    cargo build --release --locked -p roger-cli \
        --no-default-features --features control \
    && install -D target/release/roger /out/roger

FROM builder AS proxy-build
RUN --mount=type=cache,id=roger-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=roger-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=roger-target-proxy,target=/src/target \
    cargo build --release --locked -p roger-cli \
        --no-default-features --features proxy \
    && install -D target/release/roger /out/roger

FROM builder AS standalone-build
RUN --mount=type=cache,id=roger-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=roger-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=roger-target-standalone,target=/src/target \
    cargo build --release --locked -p roger-cli \
        --no-default-features --features control,proxy \
    && install -D target/release/roger /out/roger

FROM debian:bookworm-slim AS runtime-base
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["/usr/local/bin/roger"]

FROM runtime-base AS control
COPY --from=control-build /out/roger /usr/local/bin/roger
CMD ["control", "--listen", "tcp://0.0.0.0:50051"]

FROM runtime-base AS proxy
COPY --from=proxy-build /out/roger /usr/local/bin/roger
CMD ["proxy", "--control-endpoint", "tcp://127.0.0.1:50051", "--listen", "0.0.0.0:8080"]

FROM runtime-base AS standalone
COPY --from=standalone-build /out/roger /usr/local/bin/roger
CMD ["standalone"]


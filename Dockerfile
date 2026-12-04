# syntax=docker/dockerfile:1.7

FROM rust:1-alpine AS builder

RUN apk add --no-cache \
        binutils \
        build-base \
        ca-certificates \
        cmake \
        linux-headers \
        musl-dev \
        perl \
        pkgconf \
        protobuf \
        protobuf-dev

ENV CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static" \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static"

WORKDIR /src
COPY . .
RUN mkdir -p /out-dirs/var/run/roger /out-dirs/var/lib/roger \
    && chown -R 65532:65532 /out-dirs/var/run/roger /out-dirs/var/lib/roger

FROM builder AS control-build
ARG USE_MIMALLOC=false
RUN --mount=type=cache,id=roger-musl-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=roger-musl-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=roger-musl-target-control,target=/src/target \
    target="$(rustc -vV | awk '/^host: / { print $2 }')" \
    && features="control" \
    && if [ "${USE_MIMALLOC}" = "true" ]; then features="${features},mimalloc"; fi \
    && cargo build --release --locked --target "${target}" -p roger-cli \
        --no-default-features --features "${features}" \
    && install -D "target/${target}/release/roger" /out/roger \
    && ! readelf -l /out/roger | grep -q INTERP

FROM builder AS proxy-build
ARG USE_MIMALLOC=false
RUN --mount=type=cache,id=roger-musl-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=roger-musl-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=roger-musl-target-proxy,target=/src/target \
    target="$(rustc -vV | awk '/^host: / { print $2 }')" \
    && features="proxy,vendored-openssl" \
    && if [ "${USE_MIMALLOC}" = "true" ]; then features="${features},mimalloc"; fi \
    && cargo build --release --locked --target "${target}" -p roger-cli \
        --no-default-features --features "${features}" \
    && install -D "target/${target}/release/roger" /out/roger \
    && ! readelf -l /out/roger | grep -q INTERP

FROM builder AS standalone-build
ARG USE_MIMALLOC=false
RUN --mount=type=cache,id=roger-musl-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=roger-musl-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=roger-musl-target-standalone,target=/src/target \
    target="$(rustc -vV | awk '/^host: / { print $2 }')" \
    && features="control,proxy,vendored-openssl" \
    && if [ "${USE_MIMALLOC}" = "true" ]; then features="${features},mimalloc"; fi \
    && cargo build --release --locked --target "${target}" -p roger-cli \
        --no-default-features --features "${features}" \
    && install -D "target/${target}/release/roger" /out/roger \
    && ! readelf -l /out/roger | grep -q INTERP

FROM alpine:3.21 AS control
RUN apk add --no-cache ca-certificates \
    && mkdir -p /var/run/roger /var/lib/roger \
    && chown -R 65532:65532 /var/run/roger /var/lib/roger
COPY --from=control-build --chown=65532:65532 /out/roger /usr/local/bin/roger
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/roger"]
CMD ["control", "--listen", "tcp://0.0.0.0:50051"]

FROM scratch AS scratch-base
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder --chown=65532:65532 /out-dirs/var /var
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/roger"]

FROM scratch-base AS proxy
COPY --from=proxy-build --chown=65532:65532 /out/roger /usr/local/bin/roger
CMD ["proxy", "--control-endpoint", "tcp://127.0.0.1:50051"]

FROM scratch-base AS standalone
COPY --from=standalone-build --chown=65532:65532 /out/roger /usr/local/bin/roger
CMD ["standalone"]

# syntax=docker/dockerfile:1
ARG NODE_VERSION=24
ARG RUST_VERSION=1.100.0

FROM --platform=$BUILDPLATFORM node:${NODE_VERSION}-trixie-slim AS web
WORKDIR /src/web
RUN npm install --global pnpm@12.30.1
COPY web/package.json web/pnpm-lock.yaml ./
RUN --mount=type=cache,target=/pnpm-store pnpm install --frozen-lockfile --store-dir /pnpm-store
COPY web/ ./
RUN pnpm build

# Always runs on the build machine's own architecture and cross-compiles, because emulation is far slower.
FROM --platform=$BUILDPLATFORM rust:${RUST_VERSION}-trixie AS build
ARG TARGETARCH
ARG BUILDARCH
# Lower this on a machine with little memory: docker compose build --build-arg CARGO_BUILD_JOBS=2
ARG CARGO_BUILD_JOBS
WORKDIR /src
RUN case "$TARGETARCH" in amd64) t=x86_64 ;; arm64) t=aarch64 ;; *) echo "unsupported: $TARGETARCH" >&2; exit 1 ;; esac; \
    echo "$t-unknown-linux-gnu" > /target-triple; \
    rustup target add "$t-unknown-linux-gnu"; \
    if [ "$TARGETARCH" != "$BUILDARCH" ]; then \
      apt-get update && apt-get install --yes --no-install-recommends "gcc-$(echo $t | tr _ -)-linux-gnu" "libc6-dev-$TARGETARCH-cross" && rm -rf /var/lib/apt/lists/*; \
    fi
COPY . .
COPY --from=web /src/web/dist web/dist
ENV CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc \
    CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,id=mailculvert-target-$TARGETARCH \
    triple=$(cat /target-triple); \
    cargo build --release --locked --package mailculvert --target "$triple" && \
    install -D "target/$triple/release/mailculvert" /out/usr/local/bin/mailculvert
# Named volumes take ownership and mode from these directories when they are first created.
RUN install -d -m 0750 /out/volumes/data && install -d -m 0700 /out/volumes/keys

FROM gcr.io/distroless/cc-debian13:nonroot
# Copies the parent: COPY takes over the mode of what is inside its source, not of the source itself.
COPY --from=build --chown=65532:65532 /out/volumes/ /
COPY --from=build /out/usr/local/bin/mailculvert /usr/local/bin/mailculvert
USER 65532:65532
VOLUME ["/data", "/keys"]
EXPOSE 8080 2525 4650
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 CMD ["/usr/local/bin/mailculvert", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/mailculvert"]
CMD ["serve"]

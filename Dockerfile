# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Images and tools are pinned by digest. Dependabot proposes newer images. The arm64 cross compiler comes
# from Debian without a version.

FROM --platform=$BUILDPLATFORM node:24-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6 AS web
WORKDIR /src/web
ADD --checksum=sha256:a9b3e7fecaed8b0948da2739d81946ad9b01576b615970eef267e3e7f6432104 https://registry.npmjs.org/pnpm/-/pnpm-12.30.1.tgz /pnpm.tgz
RUN npm install --global /pnpm.tgz
COPY web/package.json web/pnpm-lock.yaml ./
RUN --mount=type=cache,target=/pnpm-store pnpm install --frozen-lockfile --store-dir /pnpm-store
COPY web/ ./
RUN pnpm build

# Always runs on the build machine's own architecture and cross-compiles, because emulation is far slower.
FROM --platform=$BUILDPLATFORM rust:1.101.0-trixie@sha256:5acc77a1b13f4770295cabb9bec92ad15fea1f773af2e468a26af954b2fb31be AS build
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

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
# Copies the parent: COPY takes over the mode of what is inside its source, not of the source itself.
COPY --from=build --chown=65532:65532 /out/volumes/ /
COPY --from=build /out/usr/local/bin/mailculvert /usr/local/bin/mailculvert
COPY LICENSE THIRD-PARTY-NOTICES.md /usr/share/doc/mailculvert/
# The rest of the file system may be read-only, and SQLite stops when it cannot make a temporary file.
ENV SQLITE_TMPDIR=/data
# Outside of a container the program listens on its own machine only.
ENV MAILCULVERT_HTTP_LISTEN=0.0.0.0:8080 MAILCULVERT_SMTP_LISTEN=0.0.0.0:2525 MAILCULVERT_SMTPS_LISTEN=0.0.0.0:4650
# Large bodies go back to the system once they are sent. Without it the process keeps several hundred megabytes.
ENV MALLOC_MMAP_THRESHOLD_=131072
USER 65532:65532
VOLUME ["/data", "/keys"]
EXPOSE 8080 2525 4650
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 CMD ["/usr/local/bin/mailculvert", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/mailculvert"]
CMD ["serve"]

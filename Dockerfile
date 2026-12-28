# Vossken server: one container, SQLite inside, one volume /data.
# The binaries are built on the host by `make dist` (static, CGO_ENABLED=0); see Makefile.
#
# Base: distroless static, non-root (uid 65532), no shell, no package manager.
# Pinned by digest (multi-arch index, checked 2026-12-17); update deliberately.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

ARG TARGETARCH
COPY --chmod=0555 dist/linux_${TARGETARCH}/vossken /usr/local/bin/vossken
COPY LICENSE THIRD_PARTY_LICENSES /licenses/
# An empty /data owned by the non-root user, 0700: a new named volume copies this.
# Copied from its parent folder, because older Docker versions don't set the mode of the target itself.
COPY --chown=65532:65532 --chmod=0700 dist/rootfs/ /

# The source label connects the image with this repository on GitHub.
ARG VERSION=dev
LABEL org.opencontainers.image.title="Vossken server" \
      org.opencontainers.image.description="Self-hosted sync server for the Vossken password manager" \
      org.opencontainers.image.source="https://github.com/devlancehq/vossken_server" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="$VERSION"

ENV VOSSKEN_DATA_DIR=/data \
    VOSSKEN_LISTEN=:8443
VOLUME ["/data"]
EXPOSE 8443
USER 65532:65532

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["/usr/local/bin/vossken", "server", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/vossken"]
CMD ["server", "start"]

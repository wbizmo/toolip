# Build only with architecture-specific authenticated portable bundles.
# SCM base supplies Git and CA certificates required for feature parity.
FROM buildpack-deps:bookworm-scm@sha256:c1074fbc2283024832adb97a9dab3f7717bbbb49e606cd00ccbfcdcb4ca92c8d
ARG TARGETARCH
ARG TOOLIP_VERSION
ARG SOURCE_REVISION
LABEL org.opencontainers.image.title="Toolip" \
      org.opencontainers.image.source="https://github.com/wbizmo/toolip" \
      org.opencontainers.image.licenses="PolyForm-Noncommercial-1.0.0" \
      org.opencontainers.image.vendor="Zivora Logic Ventures" \
      org.opencontainers.image.version=${TOOLIP_VERSION} \
      org.opencontainers.image.revision=${SOURCE_REVISION}
COPY --chown=0:0 bundles/${TARGETARCH}/ /opt/toolip/
COPY --chown=0:0 --chmod=0555 workspace/ /workspace/
ENV HOME=/tmp NODE_OPTIONS="" NODE_PATH=""
WORKDIR /workspace
USER 65532:65532
ENTRYPOINT ["/opt/toolip/toolip"]
CMD ["--help"]

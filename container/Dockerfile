# Online PREPARATION: stage-assets.sh pulls and saves a pinned Python ARM64
# base, checks user-supplied licensed binaries, and creates a minimal context.
# OFFLINE FINAL BUILD: build-image.sh loads that base and builds this copy-only
# file with the Docker engine's local image store and --network=none.
# No download, package manager, credentials, or source repository is copied.
ARG BASE_IMAGE
FROM --platform=linux/arm64 ${BASE_IMAGE}
COPY --chmod=755 cma-tool-runner /opt/cma/bin/cma-tool-runner
COPY runner-notices/ /opt/cma/notices/
COPY --chmod=755 mount-s3 /usr/local/bin/mount-s3
COPY --chmod=644 libfuse.so.2 /usr/lib/aarch64-linux-gnu/libfuse.so.2
COPY mount-notices/ /usr/share/doc/cma-mountpoint/
COPY --chmod=755 network-check.py /opt/security-sample/network-check.py
COPY --chown=65534:65534 workspace/ /workspace/
COPY --chown=65534:65534 workspace/ /mnt/workspace/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/workspace
ENV CMA_TOOL_RUNNER_BIND=0.0.0.0:8080
# Mountpoint's FUSE setup needs a root supervisor. Every model-invoked tool
# is explicitly dropped to nobody. Removing --tool-user is not supported.
USER 0:0
WORKDIR /workspace
EXPOSE 8080
ENTRYPOINT ["/opt/cma/bin/cma-tool-runner", "agentcore", "--tool-user=65534:65534"]

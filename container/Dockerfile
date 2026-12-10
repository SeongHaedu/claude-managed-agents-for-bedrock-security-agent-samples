# Stage B: fetch one checksummed bundle from S3 with read-only temporary
# credentials. Both bases are mirrored to private ECR before building.
ARG BASE_IMAGE
ARG FETCH_IMAGE
FROM ${FETCH_IMAGE} AS s3
ARG ASSETS_S3_URI
ARG ASSETS_SHA256
ARG AWS_REGION
RUN --mount=type=secret,id=aws,target=/root/.aws/credentials,required=true \
    AWS_EC2_METADATA_DISABLED=true aws s3 cp "$ASSETS_S3_URI" /assets.tar \
        --region "$AWS_REGION" --no-progress \
    && echo "$ASSETS_SHA256  /assets.tar" | sha256sum --check --strict

# The official AWS CLI image has no tar. Unpack offline using the same pinned
# Python base as the final image. The bundle contains only allowlisted files.
FROM ${BASE_IMAGE} AS unpack
COPY --from=s3 /assets.tar /tmp/assets.tar
RUN --network=none python3 -c \
    'import tarfile; tarfile.open("/tmp/assets.tar").extractall("/vendor", filter="data")' \
    && mkdir -p /vendor/workspace && touch /vendor/workspace/.keep

FROM ${BASE_IMAGE}
COPY --from=unpack --chmod=755 /vendor/cma-tool-runner /opt/cma/bin/cma-tool-runner
COPY --from=unpack /vendor/runner-notices/ /opt/cma/notices/
COPY --from=unpack --chmod=755 /vendor/mount-s3 /usr/local/bin/mount-s3
COPY --from=unpack --chmod=644 /vendor/libfuse.so.2 /usr/lib/aarch64-linux-gnu/libfuse.so.2
COPY --from=unpack /vendor/mount-notices/ /usr/share/doc/cma-mountpoint/
COPY --from=unpack --chmod=755 /vendor/network-check.py /opt/security-sample/network-check.py
COPY --from=unpack --chown=65534:65534 /vendor/workspace/ /workspace/
COPY --from=unpack --chown=65534:65534 /vendor/workspace/ /mnt/workspace/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/workspace
ENV CMA_TOOL_RUNNER_BIND=0.0.0.0:8080
# Mountpoint's FUSE setup needs a root supervisor. Every model-invoked tool
# is explicitly dropped to nobody. Removing --tool-user is not supported.
USER 0:0
WORKDIR /workspace
EXPOSE 8080
ENTRYPOINT ["/opt/cma/bin/cma-tool-runner", "agentcore", "--tool-user=65534:65534"]

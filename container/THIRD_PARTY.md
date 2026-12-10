# External runtime components

Supply these components separately; this repository does not redistribute them.

| Input | Requirements |
|---|---|
| Official CMA tool runner | Linux ARM64 distribution from the [CMA setup guide](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock.html); review its license. Independently checked binary SHA-256 plus included `LICENSE`, `NOTICE`, `THIRD-PARTY-NOTICES`. |
| Mountpoint and libfuse | Linux ARM64 binaries compatible with Python 3.12 Debian Bookworm; expected SHA-256 values and a directory of licenses/notices. Preparation checks ELF architecture; container smoke checks the loader/shared libraries. |
| Python base image | Docker Hub `python:3.12.16-slim-bookworm`, Linux ARM64, pinned by digest in [Step 2](../README.md#step-2-tool-runner-image); mirrored to the foundation's private ECR. |
| S3 fetch image | `amazon/aws-cli:2.36.40`, Linux ARM64, pinned by digest in Step 2; mirrored to the same ECR repository. |

For `scripts/stage-assets.sh`, use `--runner-archive /path/to/claude-managed-agents-tool-runner.zip` or `--runner-dir /path/to/extracted/distribution`. ZIP handling reads only `cma-tool-runner-linux-arm64` and the three required notice files; other members are neither extracted nor executed. Notices accompany the binary into the private S3 bundle and final image.

## Mountpoint preparation

```bash
python3 scripts/prepare-mountpoint.py --output local/mountpoint
```

The optional online helper downloads the two pinned archives in `container/dependencies.json`, checks their SHA-256 and extracts only the binary, library and notices. It requires `ar`; no package installation or maintainer scripts run. `dependency-manifest.json` provides extracted binary hashes for staging. For offline preparation, pass downloaded archives with `--mountpoint-archive` and `--libfuse-deb`.

| Recorded input | Version |
|---|---|
| Mountpoint, ARM64 | 1.25.0 |
| Debian Bookworm libfuse2, ARM64 | 2.9.9-6+b1 |

Versions/checksums come from the December 8, 2026 exercise. That record reports checking Mountpoint's release signature and Debian's signed package index; sample creation did not independently reverify those signatures or establish that these versions are latest. Matching a recorded SHA-256 is not a new signature check. See [Mountpoint release verification](https://github.com/awslabs/mountpoint-s3/blob/main/doc/INSTALL.md).

## S3/ECR build and retention

During online preparation, `stage-assets.sh --stack "$STACK" --region "$AWS_REGION"` mirrors both pinned base images to ECR and uploads `assets.tar` to `BuildAssetsBucketName/build-inputs/<sha256>/assets.tar`. The tar contains only the runner, Mountpoint, libfuse, notices and `network-check.py`; the build context contains only the Dockerfile.

The build host needs CloudFormation, ECR and STS access for stack validation, registry login and `sts:AssumeRole`. Only the temporary `BuildAssetsRoleArn` credentials enter BuildKit, with `s3:GetObject` on the dedicated bucket's `build-inputs/*`. The secret file is outside the context, mode `0600`, and removed even if the build fails; deployment credentials stay on the host.

The builder needs permitted ECR/S3 endpoints. The fetch stage downloads and checks the tar's SHA-256 using the secret. Python unpacks it with `--network=none`, then the final stage copies the files into the same Python base. No apt or pip installation runs during the build.

Keep `local/image-assets` with the matching sample revision. Keep licensed bundles/images private and credentials out of source control. Author-created `agents/` instructions are uploaded separately as read-only S3 Skills.

## Implementation sources

[Sources](../docs/SOURCES.md) maps implementation contracts and the separate AWS example/Claude Security licenses. The Claude Security plugin is neither bundled nor required.

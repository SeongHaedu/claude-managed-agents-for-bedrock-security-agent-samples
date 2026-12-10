# External runtime components

Supply these components separately; this repository does not redistribute them.

| Input | Requirements |
|---|---|
| Official CMA tool runner | Linux ARM64 distribution from the [CMA setup guide](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock.html); review its license. Independently checked binary SHA-256 plus included `LICENSE`, `NOTICE`, `THIRD-PARTY-NOTICES`. |
| Mountpoint and libfuse | Linux ARM64 binaries compatible with Python 3.12 Debian Bookworm; expected SHA-256 values and a directory of licenses/notices. Preparation checks ELF architecture; container smoke checks the loader/shared libraries. |
| Python base image | Python 3.12 Debian Bookworm ARM64, explicitly pinned by digest; pull from an approved mirror (including private ECR) and save to the assets bundle. |

For `scripts/stage-assets.sh`, use `--runner-archive /path/to/claude-managed-agents-tool-runner.zip` or `--runner-dir /path/to/extracted/distribution`. ZIP handling reads only `cma-tool-runner-linux-arm64` and the three required notice files; other members are neither extracted nor executed. Notices accompany the binary into the private build context and image, not source control.

## Mountpoint preparation

```bash
python3 scripts/prepare-mountpoint.py --output .local/mountpoint
```

The optional online helper downloads the two pinned archives in `container/dependencies.json`, checks their SHA-256 and extracts only the binary, library and notices. It requires `ar`; no package installation or maintainer scripts run. `dependency-manifest.json` provides extracted binary hashes for staging. For offline preparation, pass downloaded archives with `--mountpoint-archive` and `--libfuse-deb`.

| Recorded input | Version |
|---|---|
| Mountpoint, ARM64 | 1.25.0 |
| Debian Bookworm libfuse2, ARM64 | 2.9.9-6+b1 |

Versions/checksums come from the December 8, 2026 exercise. That record reports checking Mountpoint's release signature and Debian's signed package index; sample creation did not independently reverify those signatures or establish that these versions are latest. Matching a recorded SHA-256 is not a new signature check. See [Mountpoint release verification](https://github.com/awslabs/mountpoint-s3/blob/main/doc/INSTALL.md).

## Offline build and retention

Transfer the runner, Mountpoint, libfuse, base-image archive and notices before building offline. The final COPY-only Dockerfile preserves the base image's CA certificates, Python standard library and system libraries; it runs no apt, pip, curl or S3 download.

Keep bundles/images private under their component licenses. Git excludes local `build/`, `vendor/` and `results/`; never commit credentials or proprietary downloads. Author-created `agents/` instructions are uploaded separately as read-only S3 Skills.

## Implementation sources

[Sources](../docs/SOURCES.md) maps implementation contracts and the separate AWS example/Claude Security licenses. The Claude Security plugin is neither bundled nor required.

# External runtime components

No Claude Managed Agents tool runner binary or Claude Security plugin is
distributed in this repository. Download the official Linux ARM64 tool runner
distribution through the Amazon Bedrock Claude Managed Agents setup instructions
and review its license before using it. Supply the extracted distribution and
an independently checked binary SHA-256 to `scripts/stage-assets.sh`. Either
`--runner-archive /path/to/claude-managed-agents-tool-runner.zip` or
`--runner-dir /path/to/extracted/distribution` is accepted. A ZIP is read only
for `cma-tool-runner-linux-arm64` and the three notice files; other archive
members are neither extracted nor executed.

The staging command requires the distribution's `LICENSE`, `NOTICE`, and
`THIRD-PARTY-NOTICES` files. These travel with the binary into the private build
context and image; they do not become source-controlled sample files.

Mountpoint for Amazon S3 and libfuse are also supplied separately. Pass their
Linux ARM64 binaries, expected SHA-256 values, and a directory containing their
license and notice files. Use binaries compatible with the chosen Python 3.12
Debian Bookworm ARM64 base image. Preparation checks the ELF architecture; the
container smoke check validates the dynamic loader and shared libraries. The
repository does not redistribute these components. The optional online command
`python3 scripts/prepare-mountpoint.py --output .local/mountpoint` downloads the
two pinned archives from `container/dependencies.json`, verifies each archive's
SHA-256, and extracts only the binary, library, and notices. It requires `ar`
on the preparation host and runs no package installation or maintainer scripts.
Its `dependency-manifest.json` reports the extracted binary hashes required by
`stage-assets.sh`. Pass `--mountpoint-archive` and `--libfuse-deb` to use existing
downloaded archives without network access.

These archive versions and checksums are the inputs from the December 8
exercise: Mountpoint 1.25.0 for ARM64 and Debian Bookworm libfuse2
2.9.9-6+b1 for ARM64. That input record reports verification of Mountpoint's
release signature and Debian's signed package index. This repository does not
claim that those are the latest available versions or that their signatures
were independently reverified during sample creation.

The Python base image must be explicitly pinned by digest. An online preparation
host may pull it from an approved mirror, including private ECR, and save it in
the assets bundle. Its existing CA certificates, Python standard library, and
system libraries are preserved; the final Dockerfile does not run apt, pip,
curl, or an S3 download. The runner, Mountpoint, libfuse, base archive, and notices
must all be transferred to an offline builder before the final build.

Author-created review instructions under `agents/` are uploaded separately as
read-only S3 Skills. They are not the proprietary Claude Security plugin.
Keep prepared bundles and images private according to the component licenses.

## Implementation sources

The infrastructure and scripts in this sample were authored for its two-stage
deployment, prepared build inputs, and resource inventory contract. AWS resource
shapes and CMA API/IAM action names come from the documentation below. The
reference CMA example package is AWS Content under the AWS Intellectual
Property License, scoped to permitted CMA use; it is not treated as an
Apache- or MIT-licensed code dependency. Its source files and its license are
not relicensed or bundled into this sample.

| Implementation | Contract source |
| --- | --- |
| `infra/runtime.yaml` | [AWS::BedrockAgentCore::Runtime](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-bedrockagentcore-runtime.html), including `PlatformVersion` and VPC configuration |
| Runtime, session, and caller policies in `infra/foundation.yaml` | [CMA security and IAM roles](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-security.html) |
| Session role identity and tag | [Run your first agent](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-first-agent.html) |
| `scripts/upload_inputs.py` read-only Skills layout | [Add tools and skills](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-tools.html) |
| User-provided runner and its separate license | [AWS CMA examples](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-examples.html) and [AWS IP License](https://aws.amazon.com/legal/aws-ip-license-terms/) |

The root supervisor, non-root tool process, native S3 FUSE mount, and closed-VPC
design also reuse the design findings from a December 8, 2026 connectivity
exercise. That exercise's account identifiers, endpoint IDs, canaries, logs,
and proprietary files are not distributed here. Its result is not an
end-to-end verification of this new sample.

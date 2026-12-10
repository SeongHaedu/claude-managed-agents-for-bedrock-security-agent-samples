English | [Japanese](README_JA.md)

# Claude Managed Agents for Amazon Bedrock: Security Agent Samples

Review a small Python application through investigation and separate verification sessions, then save JSON and Markdown reports. Built with `AnthropicBedrock` 2.16.0, AgentCore Runtime V2, and read-only S3 Skills.

> [!NOTE]
> Personal sample, not an AWS-supported distribution. Original prompts and Skills; no Claude Security plugin required.

## Review workflow

![Investigation, per-candidate verification, and controller-managed validation and report storage (Japanese slide)](docs/images/example-security-scan.png)

The slide illustrates the design. This sample reads JSON from agent responses instead of the custom-tool submission shown in the slide.

| Component | Responsibility |
|---|---|
| CMA for Bedrock | Model/tool loop and conversation history |
| AgentCore Runtime V2 | Separate tool environments for investigation and verification; shared IAM role and source access |
| Local controller | Parallelism, deadlines, message/event correlation, schema/source/evidence validation, saved resource IDs and reports |

Fixtures cover SQL injection and path traversal with safe counterparts, synthetic data, in-memory SQLite, and temporary files. No web server starts. Findings require human review.

## Private tool environment

![Private architecture with AgentCore Runtime VPC connectivity, AWS service endpoints, and an optional MCP path (Japanese slide)](docs/images/aws-building-blocks.png)

The slide includes extensions: this sample does not deploy the MCP path (AgentCore Gateway / Policy / VPC Lattice), RDS, Secrets Manager, or X-Ray.

Isolated subnets have no NAT/IGW route. Tools access AWS services through endpoints; S3 mounts `skills/*` read-only at `/mnt/skills`. Read file content still reaches the model; protect reports and logs too.

<details>
<summary>Sample network diagram</summary>

```mermaid
flowchart LR
    CLI["Local controller<br/>caller IAM role"] -->|"SigV4: create sessions / events"| CMA["Amazon Bedrock<br/>managed Claude loop and history"]
    CMA -->|"session role: start tool environment"| RT
    subgraph VPC["Your VPC: isolated subnets, no NAT / IGW route"]
        RT["AgentCore Runtime V2<br/>tool runner + Python<br/>tools use UID 65534"] -->|"outbound TLS connection"| BE["Bedrock interface endpoint"]
        RT -->|"read-only /mnt/skills"| S3EP["S3 gateway endpoint"]
        AUX["ECR API / ECR DKR / Logs / STS<br/>interface endpoints"]
    end
    BE --> CMA
    S3EP --> SOURCE["S3 source bucket<br/>Skill + source code"]
    CLI -->|"upload inputs as deployment operator"| SOURCE
    CLI -->|"validated reports"| RESULT["S3 results bucket"]
```

</details>

<details>
<summary>Repository structure</summary>

```text
.
├── infra/                 Foundation and Runtime CloudFormation templates
├── container/             S3-fetch Dockerfile and pinned Mountpoint/FUSE inputs
├── scripts/               Prepare, build, deploy, upload, inspect network, clean up
├── agents/                Original investigator/verifier prompts and security-review Skill
├── fixtures/repository/   Intentionally vulnerable service.py and safe counterparts
├── schemas/               Finding, verification, and report JSON schemas
├── src/cma_security/      AnthropicBedrock SDK adapter, session orchestration, validation, and CLI
├── tests/                 Local regression tests; never uploaded to the agent
├── docs/                  Sources and slide images
└── local/, results/       Private build inputs and run evidence (gitignored)
```

</details>

## Prerequisites

| Requirement | Details |
|---|---|
| Local tools | Python 3.11+, AWS CLI v2, Docker Buildx, `ar` |
| Credentials | IAM role profile; CMA rejects IAM user/root credentials; no Anthropic API key |
| AWS access | AgentCore Runtime V2 Region/AZs and the selected Claude inference profile |
| Deployment role | CloudFormation, VPC/endpoints, IAM/PassRole, S3, ECR, AgentCore Runtime; `sts:AssumeRole` on the build-assets role |
| Image inputs | Official Linux ARM64 tool runner under its own license |

Use the [User Guide](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock.html) for current preview availability, limits, and charges.

## Environment

Run from the repository root. Use unique stack and AgentCore Runtime names per deployment.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[test]'

export AWS_PROFILE="<deployment-role-profile>"
export AWS_REGION="us-west-2"
export STACK="cma-security-sample"
mkdir -p local results
aws sts get-caller-identity
```

## Step 1: Foundation

```bash
scripts/deploy.sh foundation \
  --stack "$STACK" --region "$AWS_REGION" \
  --runtime-name cma_security_review \
  --zone-a usw2-az1 --zone-b usw2-az2 \
  --model-id us.anthropic.claude-sonnet-5-5 \
  --output local/stack-outputs.json
```

CloudFormation creates the VPC/subnets/endpoints, source/results buckets, immutable ECR repository, session/tool-runner roles, and attachable caller policy. It also outputs `BuildAssetsBucketName` and `BuildAssetsRoleArn` for a dedicated build-input bucket and read-only role. AgentCore Runtime is created in Step 3.

The tool-runner role reads only `skills/*` and connects to CMA; it cannot write reports or change IAM/network settings. Source reads outside the designated S3 endpoint are denied, including administrator reads. Authorized uploads and cleanup remain possible.

## Step 2: Tool-runner image

On an Internet-connected preparation host, extract the [official ZIP](https://docs.aws.amazon.com/bedrock/latest/userguide/samples/claude-managed-agents-tool-runner.zip) into `local/tool-runner/`, retaining `LICENSE`, `NOTICE`, and `THIRD-PARTY-NOTICES`. Adjust the path below if the archive has a parent folder.

```bash
python scripts/prepare-mountpoint.py --output local/mountpoint

scripts/stage-assets.sh \
  --stack "$STACK" --region "$AWS_REGION" \
  --runner-dir local/tool-runner \
  --runner-sha256 "$(shasum -a 256 local/tool-runner/bin/cma-tool-runner-linux-arm64 | cut -d ' ' -f 1)" \
  --mount-s3 local/mountpoint/mount-s3 \
  --mount-s3-sha256 "$(shasum -a 256 local/mountpoint/mount-s3 | cut -d ' ' -f 1)" \
  --libfuse local/mountpoint/libfuse.so.2 \
  --libfuse-sha256 "$(shasum -a 256 local/mountpoint/libfuse.so.2 | cut -d ' ' -f 1)" \
  --mount-licenses local/mountpoint/licenses \
  --base-image python:3.12.16-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df \
  --fetch-image amazon/aws-cli:2.36.40@sha256:b6aeb95d19d7f5a8cae4eb814cb16739b6b2a4f2f46f427ada6a8c9a20d9881d \
  --output local/image-assets

scripts/build-image.sh --assets local/image-assets --tag cma-security-review:local
```

| Phase | Key points |
|---|---|
| Online preparation | Check hashes/ARM64 ELF, place allowlisted binaries, notices and `network-check.py` in a tar in the dedicated S3 bucket; mirror both base images to private ECR by digest |
| Build | S3 fetch and SHA-256 check → Python unpack with `--network=none` → COPY into the final image. The build context contains only the Dockerfile |
| Access | Host: CloudFormation, ECR and STS; builder: permitted ECR/S3 endpoints. Keep all of `local/image-assets` with the matching sample revision; use `--builder NAME` if needed |
| Execution | Root supervisor mounts FUSE; model-invoked tools use UID/GID `65534:65534` and the tool-runner role |

The host handles registry login and `sts:AssumeRole`. Only temporary `BuildAssetsRoleArn` credentials, limited to `s3:GetObject` on `build-inputs/*`, enter the S3 fetch stage as a BuildKit secret; deployment credentials stay on the host.

Local runner hashes do not verify its release signature. Keep licensed bundles private. See [image inputs and licenses](container/THIRD_PARTY.md) for the S3/ECR build flow.

## Step 3: AgentCore Runtime and inputs

```bash
scripts/deploy.sh runtime \
  --stack "$STACK" --region "$AWS_REGION" \
  --image cma-security-review:local \
  --output local/stack-outputs.json

scripts/upload-inputs.sh \
  --stack "$STACK" --region "$AWS_REGION" \
  --skills agents --repository fixtures/repository \
  --output local/upload-manifest.json
```

Deploys the ECR image by digest to `"$STACK-runtime"` with `PlatformVersion: V2`. For an existing image, use `--image-uri <repository-uri>@sha256:<digest>`.

Uploads `skills/security-review/SKILL.md` and `skills/repository/service.py`; instructor tests stay local. Keep local source and S3 inputs unchanged during a review.

## Step 4: Review

As an IAM administrator, attach the generated `CallerPolicyArn` to the controller role once, then switch profiles. This policy permits review runs, not infrastructure deployment.

```bash
aws iam attach-role-policy \
  --role-name "<controller-role-name>" \
  --policy-arn "$(python -c 'import json; print(json.load(open("local/stack-outputs.json"))["CallerPolicyArn"])')"

export AWS_PROFILE="<controller-role-profile>"
cma-security run \
  --region "$AWS_REGION" \
  --foundation-stack "$STACK" --runtime-stack "$STACK-runtime" \
  --max-workers 2 --max-findings 4 \
  --output-dir results/review-001 --upload-results
```

| Option | Behavior |
|---|---|
| `--model` | Overrides foundation `ModelId`; requires matching IAM permissions |
| `--output-dir` | Must be new for each run |
| `--upload-results` | Uploads reports to `reports/<run-id>/`; omit for local storage only |

| Output | Purpose |
|---|---|
| `report.json` / `report.md` | Findings, source/hash, preconditions, impact, verification and limitations |
| `state.json` | IDs and create/send outcomes for recovery and cleanup |
| `<session-id>.events.jsonl` | Tool calls/results; private source-bearing data |
| `upload.json` | Optional report-upload outcome |

`run_status`: `completed` / `partial` / `failed`. Finding status: `supported_by_agent` / `refuted_by_agent` / `inconclusive` / `verification_failed`. Exit `0` means workflow completion, not secure code; findings are nondeterministic.

### Local checks

```bash
cma-security offline --output-dir results/instructor-001
python -m pytest
```

The offline command runs six fixture assertions, including safe counterparts, without calling CMA.

## Network checks

```bash
AWS_PROFILE="<deployment-role-profile>" python scripts/network-check.py \
  --stack "$STACK" --region "$AWS_REGION" \
  --probe-key skills/security-review/SKILL.md \
  > results/network-control-plane.json
```

| Check | Where to run / what it covers |
|---|---|
| Command above | Deployment profile: routes, endpoints and S3 read restriction |
| Returned `runtime_probe_argv` | Separately through the session's bash tool: TLS peers versus endpoint ENIs, UID, read-only FUSE and denied external connectivity |

The first check does not execute the runtime probe. For S3's gateway endpoint, check routes and bucket policy; DNS can return public IPs.

## Reuse and cleanup

Reuse stacks/images with a new results directory. Keep failed runs' state/events: creates and sends are not retried automatically (`max_retries=0`), and a local timeout may leave remote work running.

### Sessions and agents

Preview and execute cleanup for each run before removing infrastructure:

```bash
cma-security cleanup --state results/review-001/state.json
cma-security cleanup --state results/review-001/state.json --execute
```

Running sessions require `--interrupt-running`. Investigate ambiguous creates separately; cleanup cannot remove an ID it never received.

### Infrastructure

Save needed reports first. Review the inventory before `--execute`: deletion includes object versions, reports, images, retained buckets/repository, and recorded caller-policy attachments. The existing controller role remains.

```bash
export AWS_PROFILE="<deployment-role-profile>"
scripts/cleanup.sh --stack "$STACK" --region "$AWS_REGION" \
  --inventory local/cleanup-plan.json
# Inspect the inventory, including buckets, image repository, and policy attachments.
scripts/cleanup.sh --stack "$STACK" --region "$AWS_REGION" \
  --inventory local/cleanup-plan.json --execute --confirm-stack "$STACK"
```

<details>
<summary>Interrupted cleanup or a revised inventory</summary>

Resume from the saved inventory. New objects, images or attachments are refused; review a new inventory when the scope changes.

```bash
scripts/cleanup.sh --stack "$STACK" --region "$AWS_REGION" \
  --inventory local/cleanup-plan.json --execute --confirm-stack "$STACK" --resume

# Only if new data requires a revised plan: generate it, review it, then execute.
scripts/cleanup.sh --stack "$STACK" --region "$AWS_REGION" \
  --inventory local/cleanup-plan-updated.json --refresh-from local/cleanup-plan.json
scripts/cleanup.sh --stack "$STACK" --region "$AWS_REGION" \
  --inventory local/cleanup-plan-updated.json --execute --confirm-stack "$STACK"
```

</details>

## References

[MIT license](LICENSE) · [Sources and slide references](docs/SOURCES.md) · [Third-party image components](container/THIRD_PARTY.md)

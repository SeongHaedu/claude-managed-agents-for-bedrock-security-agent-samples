English | [Japanese](README_JA.md)

# Claude Managed Agents for Amazon Bedrock: Security Agent Samples

> [!NOTE]
> This is a personal sample, not an AWS-supported distribution. See [verification](docs/VERIFICATION.md) for the checks performed and their scope.

Review a small Python application with Claude Managed Agents for Amazon Bedrock. An investigation session reads the source and proposes findings. Separate verification sessions examine each candidate and attempt a bounded reproduction. A local Python controller validates the results and writes JSON and Markdown reports.

The tools run in Amazon Bedrock AgentCore Runtime V2, in a VPC with no Internet gateway or NAT route. S3 supplies the original review Skill and source through a read-only mount. CloudFormation prepares the network, IAM roles, ECR repository, and S3 buckets, then creates the runtime after the image is ready.

This repository includes SQL injection and path traversal exercises with safe counterparts. They use synthetic data, in-memory SQLite, and temporary files. They do not start a web server. The Skill and controller are original sample implementations; the Claude Security plugin is not included or required.

## Overview and architecture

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

The investigation and verification sessions each get their own conversation and tool environment. The controller limits parallel verification sessions, correlates events with the accepted user message, and records returned resource IDs for cleanup. Model verdicts and tool transcripts are evidence for a person to inspect; separate sessions do not guarantee correctness.

The controller uses `AnthropicBedrock` from `anthropic[bedrock]==2.16.0` to create agents and sessions, send messages, and stream events. The SDK handles AWS request signing and event decoding. The application handles turn deadlines, completion checks, and report validation; SDK automatic retries are disabled with `max_retries=0`.

| Responsibility | Implementation |
|---|---|
| Model/tool loop and conversation history | Claude Managed Agents for Amazon Bedrock. |
| Shell and file tools | The official tool runner in your Runtime V2 container. |
| Source access | Native `s3_mount` Skill at `/mnt/skills`; source is `/mnt/skills/repository`. |
| Network boundary | Isolated route tables, service endpoints, HTTPS egress, and an S3 bucket policy requiring the designated endpoint for reads. |
| Findings and verification | Original Skill plus a controller-created verifier session per candidate. |
| Report validation and storage | Controller checks schemas, source locations/hashes, and event evidence; writes local files and optionally S3. |

The model receives file content read by its tools. “Private VPC” describes the tool environment's network path; it does not mean that inspected text stays only in that container. Gateway is an extension point for business APIs and is not needed for this source-only exercise.

## Structure

```text
.
├── infra/                 Foundation and Runtime CloudFormation templates
├── container/             Copy-only Dockerfile and pinned Mountpoint/FUSE inputs
├── scripts/               Prepare, build, deploy, upload, inspect network, clean up
├── agents/                Original investigator/verifier prompts and security-review Skill
├── fixtures/repository/   Intentionally vulnerable service.py and safe counterparts
├── schemas/               Finding, verification, and report JSON schemas
├── src/cma_security/      AnthropicBedrock SDK adapter, session orchestration, validation, and CLI
├── tests/                 Local regression tests; never uploaded to the agent
├── docs/                  Verification scope and sources
└── local/, results/       Private build inputs and run evidence (gitignored)
```

## Prerequisites

- Python 3.11 or later, AWS CLI v2, Docker with Buildx, and `ar` for extracting the FUSE package.
- An AWS profile that supplies IAM role credentials. CMA refuses IAM user/root credentials. No Anthropic API key is used.
- A Region and two Availability Zone IDs supported by Runtime V2, plus access to the selected Claude inference profile. The walkthrough uses `us-west-2`, `usw2-az1`, and `usw2-az2`.
- Deployment permissions for CloudFormation, VPC/endpoints, IAM and role passing, S3, ECR, and AgentCore Runtime. The generated caller policy is for running the controller, not provisioning infrastructure.
- The official Linux ARM64 tool-runner distribution, acquired under its own license.

Check current [preview availability and limitations](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-limitations.html) and [charges](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock.html#claude-managed-agents-bedrock-charges). AWS resource creation and model calls incur charges.

## Environment and configuration

Run commands from this repository's root. Choose a unique stack and runtime name for each deployment.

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

## Step 1: Create the prerequisite resources

```bash
scripts/deploy.sh foundation \
  --stack "$STACK" --region "$AWS_REGION" \
  --runtime-name cma_security_review \
  --zone-a usw2-az1 --zone-b usw2-az2 \
  --model-id us.anthropic.claude-sonnet-5-5 \
  --output local/stack-outputs.json
```

This stack creates two isolated subnets, Bedrock/ECR/Logs/STS interface endpoints, an S3 gateway endpoint, source/results buckets, an immutable ECR repository, runtime/session roles, and an attachable caller policy. It does not create a runtime before an image exists.

The runtime role reads only `skills/*` in the source bucket and connects to CMA. It cannot write reports or change IAM/network configuration. The source bucket refuses `GetObject` outside its S3 endpoint, including administrator reads; authorized operator uploads and cleanup remain possible.

## Step 2: Prepare and build the tool-runner image

On a preparation host with Internet access, download the [official tool-runner ZIP](https://docs.aws.amazon.com/bedrock/latest/userguide/samples/claude-managed-agents-tool-runner.zip) and extract it under `local/tool-runner/`. Keep its `LICENSE`, `NOTICE`, and `THIRD-PARTY-NOTICES`. The following example assumes the ARM64 binary is at `local/tool-runner/bin/cma-tool-runner-linux-arm64`; adjust the directory if the archive has a parent folder.

```bash
python scripts/prepare-mountpoint.py --output local/mountpoint

scripts/stage-assets.sh \
  --runner-dir local/tool-runner \
  --runner-sha256 "$(shasum -a 256 local/tool-runner/bin/cma-tool-runner-linux-arm64 | cut -d ' ' -f 1)" \
  --mount-s3 local/mountpoint/mount-s3 \
  --mount-s3-sha256 "$(shasum -a 256 local/mountpoint/mount-s3 | cut -d ' ' -f 1)" \
  --libfuse local/mountpoint/libfuse.so.2 \
  --libfuse-sha256 "$(shasum -a 256 local/mountpoint/libfuse.so.2 | cut -d ' ' -f 1)" \
  --mount-licenses local/mountpoint/licenses \
  --base-image public.ecr.aws/docker/library/python:3.12.16-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df \
  --output local/image-assets

scripts/build-image.sh --assets local/image-assets --tag cma-security-review:local
```

`prepare-mountpoint.py` verifies pinned archive checksums. The binary hashes above record the locally acquired inputs; they are not an independent signature verification of the runner release. Staging checks ELF architecture, preserves notices, saves the base image, and writes a checksummed inventory.

For an isolated builder, transfer the complete `local/image-assets` directory through your approved artifact path, then run only `build-image.sh`. You can mirror the pinned Python base into private ECR before preparation. The final Dockerfile performs only `COPY` operations; it runs no `apt`, `pip`, GitHub download, or AWS credential-bearing command. The build selects the current Docker context's `docker` driver and includes a `--network=none` smoke test. Use `--builder NAME` if that builder has another name. The private assets may contain licensed binaries; do not commit or publish them.

The supervisor starts as root to establish FUSE mounts; `--tool-user=65534:65534` drops model-invoked tools to a non-root user. Bash still has the capabilities of that user and runtime role. The prompt is not a command sandbox.

## Step 3: Publish the image and create Runtime V2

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

The runtime phase pushes the local image to the foundation's ECR repository and creates the `"$STACK-runtime"` stack using its digest and `PlatformVersion: V2`. For an already published image, use `--image-uri <repository-uri>@sha256:<digest>`.

Input upload places the Skill at `skills/security-review/SKILL.md` and the fixture at `skills/repository/service.py`. Instructor checks and tests stay on the controller. Keep the local source and S3 objects unchanged during a review.

## Step 4: Run the security review

Attach `CallerPolicyArn` from `local/stack-outputs.json` to the IAM role used by your controller profile. Perform this once as an IAM administrator:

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

The controller uses the foundation's `ModelId` unless `--model` is supplied. Changing the model also requires matching IAM permissions. Each `--output-dir` must be new. Omit `--upload-results` to keep reports local.

| Output | How to read it |
|---|---|
| `report.json` / `report.md` | Candidate source location, hash, preconditions, claimed impact, verification result, and limitations. |
| `state.json` | Configuration, returned agent/session IDs, and create/send outcomes. Keep it for recovery and cleanup. |
| `<session-id>.events.jsonl` | Service events used to inspect the actual tool calls and results. Treat them as private source-bearing data. |
| `upload.json` | Optional report upload outcome; only the JSON and Markdown reports are uploaded under `reports/<run-id>/`. |

`run_status` is `completed`, `partial`, or `failed`. Exit code `0` means the workflow completed; it does not mean the code is secure. Findings can be `supported_by_agent`, `refuted_by_agent`, `inconclusive`, or `verification_failed`. The fixture provides two intended vulnerability classes, but the number and wording of CMA findings are nondeterministic.

Run deterministic instructor checks separately:

```bash
cma-security offline --output-dir results/instructor-001
python -m pytest
```

The offline command runs six local assertions, including safe counterparts. It makes no CMA call and does not simulate discoveries by an agent.

## Check the private network

Use the deployment profile for these read-only infrastructure checks:

```bash
AWS_PROFILE="<deployment-role-profile>" python scripts/network-check.py \
  --stack "$STACK" --region "$AWS_REGION" \
  --probe-key skills/security-review/SKILL.md \
  > results/network-control-plane.json
```

The output checks routes, endpoint placement, and the S3 read restriction. Its `runtime_probe_argv` describes a second check to execute through the agent's bash tool inside a session. That checks TLS peers against endpoint ENIs, the non-root UID, the read-only FUSE mount, and denied external connectivity. The command above does not automatically run that second check or certify a live runtime.

S3 uses a gateway endpoint and can resolve public IP addresses. Confirm its route and bucket policy; do not apply the interface-endpoint private-IP check to S3.

## Reuse, recovery, and cleanup

Reuse the deployed stacks and image for another run; choose a new result directory. Preserve a failed run's state and events. Creates and message sends are not automatically replayed. A timeout stops local waiting and can leave remote work running; inspect it before starting a replacement.

First preview cleanup of the exact CMA IDs recorded by a run:

```bash
cma-security cleanup --state results/review-001/state.json
cma-security cleanup --state results/review-001/state.json --execute
```

Running sessions are refused unless `--interrupt-running` is also supplied. Ambiguous create outcomes require investigation; cleanup cannot remove an ID it never received. Repeat this per run before deleting the infrastructure.

Use the deployment profile to inventory the infrastructure and explicitly delete it:

```bash
export AWS_PROFILE="<deployment-role-profile>"
scripts/cleanup.sh --stack "$STACK" --region "$AWS_REGION" \
  --inventory local/cleanup-plan.json
# Inspect the inventory, including buckets, image repository, and policy attachments.
scripts/cleanup.sh --stack "$STACK" --region "$AWS_REGION" \
  --inventory local/cleanup-plan.json --execute --confirm-stack "$STACK"
```

This deletes the selected runtime/foundation resources and retained sample buckets/repository, including object versions, reports, and images, and detaches the generated caller policy from the recorded role attachments. It does not delete the existing controller role. Preserve reports first.

If cleanup is interrupted, inspect the saved inventory and resume its remaining targets. Newly added objects, images or attachments are refused. Generate and review a separate inventory if the approved scope must change.

```bash
scripts/cleanup.sh --stack "$STACK" --region "$AWS_REGION" \
  --inventory local/cleanup-plan.json --execute --confirm-stack "$STACK" --resume

# Only if new data requires a revised plan: generate it, review it, then execute.
scripts/cleanup.sh --stack "$STACK" --region "$AWS_REGION" \
  --inventory local/cleanup-plan-updated.json --refresh-from local/cleanup-plan.json
scripts/cleanup.sh --stack "$STACK" --region "$AWS_REGION" \
  --inventory local/cleanup-plan-updated.json --execute --confirm-stack "$STACK"
```

## Verification and sources

The sample was deployed and exercised end to end in `us-west-2` on December 10, 2026 with `AnthropicBedrock` 2.16.0. The run investigated the bundled SQL injection and path traversal examples, verified both in separate sessions, and uploaded matching JSON and Markdown reports to S3. Runtime diagnostics confirmed private endpoint connections and the read-only S3 mount. See [verification](docs/VERIFICATION.md) for the conditions, evidence checks, and scope.

Original repository code is under [MIT](LICENSE). Acquired tool-runner and third-party image dependencies retain their own licenses. See [sources and third-party inputs](docs/SOURCES.md).

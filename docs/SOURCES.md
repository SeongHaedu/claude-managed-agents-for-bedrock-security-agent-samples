# Sources and third-party inputs

This sample's application, instructions and vulnerable fixture implement a Claude Managed Agents for Amazon Bedrock security-review workflow, not the Claude Security product or plugin.

## Service contracts

Public contracts checked December 9, 2026; SDK interfaces checked December 10.

| Source | Use in this sample |
|---|---|
| [CMA User Guide](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock.html) | Service setup and official runner acquisition |
| [First agent](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-first-agent.html) | Agents, sessions, event streams, user messages; session-role identity/tag |
| [Sessions, events, results](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-sessions.html) | Lifecycle and completion |
| [Tools and Skills](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-tools.html) | Tool definitions, read-only S3 Skills in `scripts/upload_inputs.py` |
| [Security and IAM](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-security.html) | Caller/session/runner identities and `infra/foundation.yaml` policies |
| [CloudFormation Runtime](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-bedrockagentcore-runtime.html) | `infra/runtime.yaml`: `PlatformVersion`, VPC, runtime artifact |
| [AWS examples](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-examples.html) | PrivateLink/S3 reference designs; separately licensed runner |
| [Anthropic SDK 2.16.0](https://github.com/anthropics/anthropic-sdk-python/tree/v2.16.0) | Controller's `AnthropicBedrock` agent/session/event APIs |

The investigation → separate verification → report flow draws on the [Claude Security README](https://github.com/anthropics/claude-plugins-official/blob/main/plugins/claude-security/README.md). The plugin has its own [license](https://github.com/anthropics/claude-plugins-official/blob/main/plugins/claude-security/LICENSE); it is neither bundled nor required.

The infrastructure and scripts were authored for this sample's two-stage deployment, prepared inputs and resource inventory. The reference CMA example package is AWS Content under the [AWS Intellectual Property License](https://aws.amazon.com/legal/aws-ip-license-terms/), limited to permitted CMA use—not an Apache/MIT dependency. Its source and license are neither bundled nor relicensed here.

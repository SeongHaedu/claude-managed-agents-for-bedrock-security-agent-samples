# Sources and third-party inputs

The application, review instructions, and vulnerable fixture in this repository implement a security-review workflow for Claude Managed Agents for Amazon Bedrock. They do not contain the Claude Security plugin, and they do not implement the Claude Security product.

## Service contracts

The implementation follows these public documents, checked on December 9, 2026:

- [Claude Managed Agents for Amazon Bedrock](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock.html).
- [Run your first agent](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-first-agent.html): agent creation, sessions, event streaming, and user messages.
- [Sessions, events, and results](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-sessions.html): lifecycle and completion conditions.
- [Add tools and skills](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-tools.html): tool definitions and native S3 Skills.
- [Security and IAM roles](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-security.html): caller, session, and tool-runner identities.
- [CloudFormation Runtime resource](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-bedrockagentcore-runtime.html): `PlatformVersion`, VPC configuration, and runtime artifact.
- [AWS examples](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-examples.html): reference designs for PrivateLink and S3 access. Those examples have their own AWS IP License; this repository does not distribute their source package.
- [Anthropic Python SDK 2.16.0](https://github.com/anthropics/anthropic-sdk-python/tree/v2.16.0): `AnthropicBedrock` agents, sessions, and event APIs used by the controller. SDK interfaces were checked on December 10, 2026.

The investigation → separate verification → report workflow is inspired by the [Claude Security README](https://github.com/anthropics/claude-plugins-official/blob/main/plugins/claude-security/README.md). Its [license](https://github.com/anthropics/claude-plugins-official/blob/main/plugins/claude-security/LICENSE) governs that plugin separately. Installing the plugin is not a prerequisite for this sample.

## Image inputs

Acquire the official tool-runner distribution using the instructions in the [User Guide](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock.html). Supply its Linux ARM64 binary and included license/notice files to the staging command. Review the distribution's terms before use. The binary is not committed to this repository.

The build also needs a Linux ARM64 Python base image, Mountpoint for Amazon S3, and its FUSE library. Staging preserves third-party license and notice files. Local `build/`, `vendor/`, and `results/` directories are excluded from Git; do not add credentials or downloaded proprietary distributions to commits.

See [Mountpoint installation](https://github.com/awslabs/mountpoint-s3/blob/main/doc/INSTALL.md) for release verification. Use checksums for transferred binaries and digest-pinned base images when preparing an isolated build environment.

## Documentation references

README organization and English/Japanese navigation follow these user-provided samples:

- [AgentCore Runtime V2 samples](https://github.com/SeongHaedu/amazon-bedrock-agentcore-runtime-v2-samples).
- [AgentCore Gateway LLM Gateway samples](https://github.com/SeongHaedu/amazon-bedrock-agentcore-gateway-llm-gateway-samples).

Their implementations, authentication flows, and historical service-availability statements are not automatically applicable to this sample.

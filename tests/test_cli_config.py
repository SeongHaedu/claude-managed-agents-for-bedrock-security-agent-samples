import unittest

from cma_security.cli import parser, resolve_config


class StackClient:
    def describe_stacks(self, StackName):
        values = {
            "foundation": {
                "SessionRoleArn": "arn:aws:iam::111122223333:role/sample-session",
                "SourceBucketName": "sample-source",
                "ModelId": "us.anthropic.claude-opus-5-5",
            },
            "runtime": {
                "RuntimeArn": "arn:aws:bedrock-agentcore:us-west-2:111122223333:runtime/sample-123",
            },
        }[StackName]
        return {"Stacks": [{"Outputs": [{"OutputKey": k, "OutputValue": v} for k, v in values.items()]}]}


class Session:
    def client(self, name):
        assert name == "cloudformation"
        return StackClient()


class ConfigurationTest(unittest.TestCase):
    def test_uses_model_authorized_by_the_deployed_foundation(self):
        args = parser().parse_args(["run", "--region", "us-west-2", "--foundation-stack", "foundation", "--runtime-stack", "runtime"])
        self.assertEqual(resolve_config(args, Session()).model, "us.anthropic.claude-opus-5-5")

    def test_explicit_model_takes_precedence(self):
        args = parser().parse_args([
            "run", "--region", "us-west-2", "--foundation-stack", "foundation", "--runtime-stack", "runtime",
            "--model", "us.anthropic.claude-sonnet-5-5",
        ])
        self.assertEqual(resolve_config(args, Session()).model, "us.anthropic.claude-sonnet-5-5")

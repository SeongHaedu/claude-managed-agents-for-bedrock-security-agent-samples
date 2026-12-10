"""Regression checks for infrastructure cleanup; every AWS operation is mocked."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import cleanup as infra_cleanup
import deploy as infra_deploy


ACCOUNT = "0" * 12
REGION = "us-west-2"
NAME = "security-test"
FOUNDATION = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/{NAME}/original"
RUNTIME = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/{NAME}-runtime/original"
RUNTIME_ARN = f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:runtime/cma_security_review-original"
POLICY = f"arn:aws:iam::{ACCOUNT}:policy/sample-caller"


def cli_error(code):
    return subprocess.CalledProcessError(
        255, ["aws"], stderr=f"An error occurred ({code}) when calling the operation: test failure"
    )


def resource(logical, kind, physical):
    return {"LogicalResourceId": logical, "ResourceType": kind,
            "PhysicalResourceId": physical, "ResourceStatus": "CREATE_COMPLETE"}


class Cloud:
    def __init__(self):
        self.account = ACCOUNT
        self.calls = []
        self.writes = []
        self.error = None
        self.interrupt = False
        self.bindings = {
            "RuntimeName": "cma_security_review",
            "RuntimeRoleArn": f"arn:aws:iam::{ACCOUNT}:role/sample-runtime",
            "SessionRoleName": "sample-session",
        }
        self.foundation = {
            "StackId": FOUNDATION, "StackStatus": "CREATE_COMPLETE",
            "Tags": [{"Key": "Sample", "Value": "cma-security-review"}],
            "Parameters": [{"ParameterKey": "RuntimeName", "ParameterValue": "cma_security_review"}],
        }
        self.runtime = {
            "StackId": RUNTIME, "StackStatus": "CREATE_COMPLETE",
            "Tags": self.foundation["Tags"],
            "Parameters": [{"ParameterKey": key, "ParameterValue": value} for key, value in self.bindings.items()],
            "Outputs": [{"OutputKey": "RuntimeArn", "OutputValue": RUNTIME_ARN}],
        }
        self.resources = [
            resource("SourceBucket", "AWS::S3::Bucket", "owned-source"),
            resource("ResultsBucket", "AWS::S3::Bucket", "owned-results"),
            resource("BuildAssetsBucket", "AWS::S3::Bucket", "owned-build-assets"),
            resource("ImageRepository", "AWS::ECR::Repository", "owned-images"),
            resource("RuntimeRole", "AWS::IAM::Role", "sample-runtime"),
            resource("SessionRole", "AWS::IAM::Role", "sample-session"),
            resource("CallerPolicy", "AWS::IAM::ManagedPolicy", POLICY),
        ]
        self.runtime_resources = [resource("Runtime", "AWS::BedrockAgentCore::Runtime", RUNTIME_ARN)]
        self.buckets = {
            "owned-source": {"owner": FOUNDATION, "versions": [{"Key": "skills/code.py", "VersionId": "original"}], "multipart": []},
            "owned-results": {"owner": FOUNDATION, "versions": [], "multipart": []},
            "owned-build-assets": {
                "owner": FOUNDATION,
                "versions": [
                    {"Key": "build-inputs/assets.tar", "VersionId": "previous"},
                    {"Key": "build-inputs/assets.tar", "VersionId": "current"},
                ],
                "delete_markers": [{"Key": "build-inputs/old.tar", "VersionId": "deleted"}],
                "multipart": [{"Key": "build-inputs/pending.tar", "UploadId": "pending"}],
            },
        }
        self.repository = {"owner": FOUNDATION, "images": [{"imageDigest": "sha256:" + "a" * 64, "imageTag": "runner"}]}
        self.policy = {"PolicyRoles": [{"RoleName": "operator"}]}
        self.logs = ["/aws/bedrock-agentcore/runtimes/cma_security_review-original-DEFAULT"]

    def stack(self, region, identifier):
        self.calls.append(("stack", identifier))
        if identifier in (NAME, FOUNDATION):
            return copy.deepcopy(self.foundation)
        if identifier in (NAME + "-runtime", RUNTIME):
            return copy.deepcopy(self.runtime)
        raise AssertionError(f"Unexpected stack lookup: {identifier}")

    def aws(self, region, service, operation, *args):
        self.calls.append((service, operation, args))
        if self.error and (service, operation) == self.error[:2]:
            raise cli_error(self.error[2])
        flags = dict(zip(args[::2], args[1::2]))
        if (service, operation) == ("sts", "get-caller-identity"):
            return {"Account": self.account}
        if (service, operation) == ("cloudformation", "list-stack-resources"):
            values = self.resources if flags["--stack-name"] == FOUNDATION else self.runtime_resources
            return {"StackResourceSummaries": copy.deepcopy(values)}
        if service == "s3api":
            name = flags["--bucket"]
            if name not in self.buckets:
                raise cli_error("NoSuchBucket")
            bucket = self.buckets[name]
            if operation == "get-bucket-tagging":
                return {"TagSet": ([{"Key": "SampleStackId", "Value": bucket["owner"]}]
                                   if bucket["owner"] is not None else [])}
            if operation == "list-object-versions":
                return {"Versions": copy.deepcopy(bucket["versions"]),
                        "DeleteMarkers": copy.deepcopy(bucket.get("delete_markers", []))}
            if operation == "list-multipart-uploads":
                return {"Uploads": copy.deepcopy(bucket["multipart"])}
            self.writes.append((service, operation, flags))
            if operation == "delete-objects":
                objects = json.loads(flags["--delete"])["Objects"]
                bucket["versions"] = [item for item in bucket["versions"] if item not in objects]
                if "delete_markers" in bucket:
                    bucket["delete_markers"] = [item for item in bucket["delete_markers"] if item not in objects]
            elif operation == "abort-multipart-upload":
                bucket["multipart"] = [item for item in bucket["multipart"] if item["UploadId"] != flags["--upload-id"]]
            elif operation == "delete-bucket":
                assert not bucket["versions"] and not bucket["multipart"] and not bucket.get("delete_markers")
                del self.buckets[name]
            else:
                raise AssertionError(operation)
            return {}
        if service == "ecr":
            if self.repository is None:
                raise cli_error("RepositoryNotFoundException")
            if operation == "describe-repositories":
                return {"repositories": [{"repositoryName": "owned-images", "repositoryArn": "owned-images-arn"}]}
            if operation == "list-tags-for-resource":
                return {"tags": [{"Key": "SampleStackId", "Value": self.repository["owner"]}]}
            if operation == "list-images":
                return {"imageIds": copy.deepcopy(self.repository["images"])}
            self.writes.append((service, operation, flags))
            if operation == "batch-delete-image":
                digests = {item["imageDigest"] for item in json.loads(flags["--image-ids"])}
                self.repository["images"] = [item for item in self.repository["images"] if item["imageDigest"] not in digests]
            elif operation == "delete-repository":
                assert not self.repository["images"] and "--force" not in flags
                self.repository = None
            else:
                raise AssertionError(operation)
            return {}
        if service == "iam":
            if self.policy is None:
                raise cli_error("NoSuchEntity")
            if operation == "list-entities-for-policy":
                return copy.deepcopy(self.policy)
            assert operation == "detach-role-policy"
            self.writes.append((service, operation, flags))
            self.policy["PolicyRoles"] = []
            return {}
        if service == "logs":
            if operation == "describe-log-groups":
                return {"logGroups": [{"logGroupName": name} for name in self.logs]}
            assert operation == "delete-log-group"
            self.writes.append((service, operation, flags))
            self.logs.remove(flags["--log-group-name"])
            return {}
        raise AssertionError((service, operation))

    def command(self, args):
        operation = args[5]
        if operation == "wait":
            return
        assert operation == "delete-stack"
        identifier = args[-1]
        self.writes.append(("cloudformation", "delete-stack", identifier))
        if identifier == FOUNDATION:
            self.foundation = None
            self.policy = None
            if self.interrupt:
                self.interrupt = False
                raise RuntimeError("Simulated interruption after foundation deletion")
        else:
            assert identifier == RUNTIME
            self.runtime = None


@pytest.fixture
def cloud(monkeypatch):
    cloud = Cloud()
    monkeypatch.setattr(infra_cleanup, "aws", cloud.aws)
    monkeypatch.setattr(infra_cleanup, "optional_stack", cloud.stack)
    monkeypatch.setattr(infra_cleanup, "owned_foundation", lambda args: (cloud.stack(args.region, args.stack), {}))
    monkeypatch.setattr(infra_cleanup, "command", cloud.command)
    return cloud


def args():
    return SimpleNamespace(stack=NAME, region=REGION)


def execute_saved(monkeypatch, tmp_path, saved, *, resume=True):
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(saved))
    command = ["cleanup.py", "--stack", NAME, "--region", REGION, "--inventory", str(path),
               "--execute", "--confirm-stack", NAME]
    if resume:
        command.append("--resume")
    monkeypatch.setattr(sys, "argv", command)
    infra_cleanup.main()


def test_rollback_complete_is_ready_for_redeploy(monkeypatch):
    stack = Cloud().foundation
    stack["StackStatus"] = "UPDATE_ROLLBACK_COMPLETE"
    monkeypatch.setattr(infra_deploy, "stack", lambda *_: stack)
    assert infra_deploy.selected_foundation(args())[0] == stack
    stack["StackStatus"] = "CREATE_FAILED"
    with pytest.raises(ValueError, match="not ready"):
        infra_deploy.selected_foundation(args())
    assert infra_deploy.owned_foundation(args())[0] == stack


def test_deploy_entrypoint_retries_update_rollback_complete(monkeypatch):
    stack = Cloud().foundation
    stack["StackStatus"] = "UPDATE_ROLLBACK_COMPLETE"
    stack["Outputs"] = [{"OutputKey": "RuntimeName", "OutputValue": "cma_security_review"}]
    monkeypatch.setattr(infra_deploy, "optional_stack", lambda *_: stack)
    monkeypatch.setattr(infra_deploy, "stack", lambda *_: stack)
    deployments = []

    def deploy(*arguments):
        deployments.append(arguments)
        return stack

    monkeypatch.setattr(infra_deploy, "deploy", deploy)
    monkeypatch.setattr(sys, "argv", ["deploy.py", "foundation", "--stack", NAME, "--region", REGION,
                                      "--zone-a", "usw2-az1", "--zone-b", "usw2-az2"])
    infra_deploy.main()
    assert len(deployments) == 1 and deployments[0][2] == "foundation.yaml"


@pytest.mark.parametrize("status", ["CREATE_FAILED", "ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"])
def test_failed_stacks_without_outputs_can_be_deleted(cloud, status):
    cloud.foundation["StackStatus"] = status
    cloud.runtime["StackStatus"] = "CREATE_FAILED"
    cloud.runtime.pop("Outputs")
    cloud.repository = None  # A physical ID was assigned before creation failed.
    plan = infra_cleanup.inventory(args())
    assert plan["runtime_present"] and plan["repository"] is None and plan["log_groups"] == cloud.logs
    assert plan["runtime_arn"] == RUNTIME_ARN
    infra_cleanup.execute(plan)
    assert cloud.foundation is None and cloud.runtime is None and not cloud.buckets and not cloud.logs


def test_failed_runtime_without_generated_arn_skips_logs(cloud):
    cloud.runtime["StackStatus"] = "CREATE_FAILED"
    cloud.runtime.pop("Outputs")
    cloud.runtime_resources = []
    plan = infra_cleanup.inventory(args())
    assert plan["runtime_arn"] is None and not plan["log_groups"]
    assert not any(call[:2] == ("logs", "describe-log-groups") for call in cloud.calls)


@pytest.mark.parametrize("keep_name", [True, False])
def test_incomplete_foundation_cannot_claim_existing_runtime(cloud, keep_name):
    cloud.foundation["StackStatus"] = "CREATE_FAILED"
    cloud.resources = []
    if not keep_name:
        cloud.foundation["Parameters"] = []
    cloud.runtime["Parameters"][1]["ParameterValue"] = "old-foundation-role"
    with pytest.raises(ValueError, match="ownership.*incomplete"):
        infra_cleanup.inventory(args())
    assert not cloud.writes


def test_physical_runtime_arn_must_match_account(cloud):
    cloud.runtime.pop("Outputs")
    cloud.runtime_resources[0]["PhysicalResourceId"] = RUNTIME_ARN.replace(ACCOUNT, "1" * 12)
    with pytest.raises(ValueError, match="account and Region"):
        infra_cleanup.inventory(args())
    assert not cloud.writes


def test_incomplete_foundation_ignores_resources_never_created(cloud):
    cloud.foundation["StackStatus"] = "CREATE_FAILED"
    cloud.runtime = None
    cloud.resources = [resource("SourceBucket", "AWS::S3::Bucket", "")]
    plan = infra_cleanup.inventory(args())
    assert plan["resource_names"] == {} and plan["buckets"] == [] and plan["repository"] is None
    infra_cleanup.execute(plan)
    assert cloud.writes == [("cloudformation", "delete-stack", FOUNDATION)]


def test_failed_stack_ownership_is_still_required(cloud):
    cloud.foundation["StackStatus"] = "CREATE_FAILED"
    cloud.foundation["Tags"] = []
    with pytest.raises(ValueError, match="ownership|Sample"):
        infra_cleanup.inventory(args())
    assert not cloud.writes


def test_failed_runtime_with_other_foundation_role_is_rejected(cloud):
    cloud.runtime["StackStatus"] = "CREATE_FAILED"
    cloud.runtime.pop("Outputs")
    cloud.runtime["Parameters"][1]["ParameterValue"] = "another-role"
    with pytest.raises(ValueError, match="another foundation"):
        infra_cleanup.inventory(args())
    assert not cloud.writes


def test_resume_after_foundation_deletion_and_repeat_after_completion(cloud, monkeypatch, tmp_path):
    saved = infra_cleanup.inventory(args())
    cloud.interrupt = True
    with pytest.raises(RuntimeError, match="Simulated interruption"):
        infra_cleanup.execute(saved)
    assert cloud.foundation is None and cloud.buckets and cloud.repository is not None
    cloud.calls.clear()
    execute_saved(monkeypatch, tmp_path, saved)
    assert cloud.buckets == {} and cloud.repository is None
    assert all(call[1] in (FOUNDATION, RUNTIME) for call in cloud.calls if call[0] == "stack")
    writes = len(cloud.writes)
    execute_saved(monkeypatch, tmp_path, saved)
    assert len(cloud.writes) == writes


def test_original_v1_inventory_can_resume_after_foundation_deletion(cloud, monkeypatch, tmp_path):
    saved = infra_cleanup.inventory(args())
    for key in ["foundation_present", "runtime_present", "ownership_resources", "resource_names",
                "foundation_bindings", "runtime_arn", "image_ids"]:
        saved.pop(key)
    saved["version"] = 1
    cloud.foundation = cloud.runtime = None
    execute_saved(monkeypatch, tmp_path, saved)
    assert not cloud.buckets and cloud.repository is None
    assert not any(call[:2] == ("cloudformation", "delete-stack") for call in cloud.writes)


@pytest.mark.parametrize("addition", ["object", "upload", "image", "tag", "attachment", "resource",
                                    "build_version", "build_upload", "build_delete_marker"])
def test_resume_refuses_new_targets_before_any_mutation(cloud, monkeypatch, tmp_path, addition):
    saved = infra_cleanup.inventory(args())
    if addition == "object":
        cloud.buckets["owned-source"]["versions"].append({"Key": "new", "VersionId": "new"})
    elif addition == "upload":
        cloud.buckets["owned-source"]["multipart"].append({"Key": "new", "UploadId": "new"})
    elif addition == "image":
        cloud.repository["images"].append({"imageDigest": "sha256:" + "b" * 64})
    elif addition == "tag":
        cloud.repository["images"].append({"imageDigest": "sha256:" + "a" * 64, "imageTag": "new"})
    elif addition == "attachment":
        cloud.policy["PolicyRoles"].append({"RoleName": "another"})
    elif addition == "build_version":
        cloud.buckets["owned-build-assets"]["versions"].append({"Key": "build-inputs/assets.tar", "VersionId": "new"})
    elif addition == "build_upload":
        cloud.buckets["owned-build-assets"]["multipart"].append({"Key": "build-inputs/pending.tar", "UploadId": "new"})
    elif addition == "build_delete_marker":
        cloud.buckets["owned-build-assets"]["delete_markers"].append({"Key": "build-inputs/old.tar", "VersionId": "new"})
    else:
        cloud.resources.append(resource("Extra", "AWS::EC2::SecurityGroup", "sg-new"))
    with pytest.raises(ValueError, match="New "):
        execute_saved(monkeypatch, tmp_path, saved)
    assert not cloud.writes


@pytest.mark.parametrize("operation", [("s3api", "get-bucket-tagging"), ("ecr", "describe-repositories"),
                                      ("iam", "list-entities-for-policy")])
def test_access_denied_is_never_treated_as_absence(cloud, operation):
    saved = infra_cleanup.inventory(args())
    cloud.foundation = cloud.runtime = None
    cloud.error = (*operation, "AccessDenied")
    with pytest.raises(subprocess.CalledProcessError):
        infra_cleanup.inventory(args(), saved)
    assert not cloud.writes


@pytest.mark.parametrize("target", ["bucket", "repository"])
def test_resume_refuses_foreign_storage_tags(cloud, target):
    saved = infra_cleanup.inventory(args())
    cloud.foundation = cloud.runtime = None
    if target == "bucket":
        cloud.buckets["owned-source"]["owner"] = "another-stack"
    else:
        cloud.repository["owner"] = "another-stack"
    with pytest.raises(ValueError, match="ownership tag"):
        infra_cleanup.inventory(args(), saved)
    assert not cloud.writes


@pytest.mark.parametrize("key", ["account", "region", "stack", "foundation_stack_id"])
def test_saved_identity_is_bound_to_caller_and_original_stack(cloud, key):
    saved = infra_cleanup.inventory(args())
    saved[key] = "different"
    with pytest.raises(ValueError, match="identity|match"):
        infra_cleanup.inventory(args(), saved)
    assert not cloud.writes


def test_refresh_orphaned_storage_is_plan_only_then_separately_approved(cloud, monkeypatch, tmp_path):
    saved = infra_cleanup.inventory(args())
    cloud.foundation = cloud.runtime = None
    cloud.buckets["owned-source"]["versions"].append({"Key": "new", "VersionId": "new"})
    old = tmp_path / "old.json"
    new = tmp_path / "new.json"
    old.write_text(json.dumps(saved))
    monkeypatch.setattr(sys, "argv", ["cleanup.py", "--stack", NAME, "--region", REGION,
                                      "--inventory", str(new), "--refresh-from", str(old)])
    infra_cleanup.main()
    assert not cloud.writes
    refreshed = json.loads(new.read_text())
    assert len(refreshed["buckets"][0]["versions"]) == 2
    execute_saved(monkeypatch, tmp_path, refreshed, resume=False)
    assert not cloud.buckets and cloud.repository is None


def test_plain_execute_requires_resume_after_partial_deletion(cloud, monkeypatch, tmp_path):
    saved = infra_cleanup.inventory(args())
    cloud.foundation = cloud.runtime = None
    with pytest.raises(ValueError, match="--resume"):
        execute_saved(monkeypatch, tmp_path, saved, resume=False)
    assert not cloud.writes


def test_build_assets_inventory_and_deletion_include_versions_markers_and_uploads(cloud, monkeypatch, tmp_path):
    plan = infra_cleanup.inventory(args())
    bucket = next(item for item in plan["buckets"] if item["name"] == "owned-build-assets")
    assert plan["resource_names"]["BuildAssetsBucket"] == bucket["name"]
    assert bucket["versions"] == [
        {"Key": "build-inputs/assets.tar", "VersionId": "current"},
        {"Key": "build-inputs/assets.tar", "VersionId": "previous"},
        {"Key": "build-inputs/old.tar", "VersionId": "deleted"},
    ]
    assert bucket["multipart"] == [{"Key": "build-inputs/pending.tar", "UploadId": "pending"}]
    execute_saved(monkeypatch, tmp_path, plan, resume=False)
    writes = [(operation, flags) for service, operation, flags in cloud.writes
              if service == "s3api" and flags["--bucket"] == bucket["name"]]
    assert [operation for operation, _ in writes] == ["abort-multipart-upload", "delete-objects", "delete-bucket"]
    assert writes[0][1]["--key"] == bucket["multipart"][0]["Key"]
    assert writes[0][1]["--upload-id"] == bucket["multipart"][0]["UploadId"]
    assert json.loads(writes[1][1]["--delete"])["Objects"] == bucket["versions"]
    assert bucket["name"] not in cloud.buckets


@pytest.mark.parametrize("owner", [None, "another-stack"])
@pytest.mark.parametrize("resume", [False, True])
def test_build_assets_ownership_is_required_before_reading_contents(cloud, owner, resume):
    saved = infra_cleanup.inventory(args()) if resume else None
    if resume:
        cloud.foundation = cloud.runtime = None
    cloud.buckets["owned-build-assets"]["owner"] = owner
    cloud.calls.clear()
    with pytest.raises(ValueError, match="ownership tag"):
        infra_cleanup.inventory(args(), saved)
    assert not any(call[0] == "s3api" and call[1] in ("list-object-versions", "list-multipart-uploads")
                   and "owned-build-assets" in call[2] for call in cloud.calls)
    assert not cloud.writes


def test_build_assets_output_must_match_physical_resource(cloud):
    cloud.foundation["Outputs"] = [{"OutputKey": "BuildAssetsBucketName", "OutputValue": "another-bucket"}]
    with pytest.raises(ValueError, match="inconsistent.*BuildAssetsBucket"):
        infra_cleanup.inventory(args())
    assert not cloud.writes


@pytest.mark.parametrize("version", [1, 2])
def test_old_inventory_without_build_assets_never_discovers_or_deletes_unrecorded_bucket(cloud, monkeypatch, tmp_path, version):
    cloud.resources = [item for item in cloud.resources if item["LogicalResourceId"] != "BuildAssetsBucket"]
    untouched = copy.deepcopy(cloud.buckets["owned-build-assets"])
    saved = infra_cleanup.inventory(args())
    assert "BuildAssetsBucket" not in saved["resource_names"]
    if version == 1:
        for key in ["foundation_present", "runtime_present", "ownership_resources", "resource_names",
                    "foundation_bindings", "runtime_arn", "image_ids"]:
            saved.pop(key)
        saved["version"] = 1
    cloud.foundation = cloud.runtime = None
    cloud.calls.clear()
    execute_saved(monkeypatch, tmp_path, saved)
    assert cloud.buckets == {"owned-build-assets": untouched}
    assert not any(call[0] == "s3api" and "owned-build-assets" in call[2] for call in cloud.calls)


def test_build_assets_version_added_during_cleanup_is_preserved(cloud):
    plan = infra_cleanup.inventory(args())
    new_version = {"Key": "build-inputs/assets.tar", "VersionId": "concurrent"}
    cloud.buckets["owned-build-assets"]["versions"].append(new_version)
    with pytest.raises(ValueError, match="Bucket changed during cleanup"):
        infra_cleanup.execute(plan)
    assert cloud.buckets["owned-build-assets"]["versions"] == [new_version]
    assert not any(service == "s3api" and operation == "delete-bucket" and flags["--bucket"] == "owned-build-assets"
                   for service, operation, flags in cloud.writes)


def test_build_assets_bucket_security_and_build_only_read_role():
    yaml = pytest.importorskip("yaml")
    template = yaml.load((ROOT / "infra/foundation.yaml").read_text(), Loader=yaml.BaseLoader)
    resources = template["Resources"]
    bucket = resources["BuildAssetsBucket"]
    assert bucket["Type"] == "AWS::S3::Bucket"
    assert bucket["DeletionPolicy"] == bucket["UpdateReplacePolicy"] == "Retain"
    properties = bucket["Properties"]
    assert properties["Tags"] == [{"Key": "SampleStackId", "Value": "AWS::StackId"}]
    assert properties["VersioningConfiguration"] == {"Status": "Enabled"}
    assert properties["OwnershipControls"] == {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}
    assert properties["PublicAccessBlockConfiguration"] == {
        "BlockPublicAcls": "true", "BlockPublicPolicy": "true",
        "IgnorePublicAcls": "true", "RestrictPublicBuckets": "true",
    }
    assert properties["BucketEncryption"]["ServerSideEncryptionConfiguration"] == [
        {"ServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}},
    ]
    bucket_policy = resources["BuildAssetsBucketPolicy"]["Properties"]
    assert bucket_policy["Bucket"] == "BuildAssetsBucket"
    assert bucket_policy["PolicyDocument"]["Statement"] == [{
        "Sid": "TLSOnly", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
        "Resource": ["BuildAssetsBucket.Arn", "${BuildAssetsBucket.Arn}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    }]
    role = resources["BuildAssetsRole"]
    assert role["Type"] == "AWS::IAM::Role"
    assert role["Properties"]["AssumeRolePolicyDocument"]["Statement"] == [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"},
    }]
    policies = role["Properties"]["Policies"]
    assert len(policies) == 1
    assert policies[0]["PolicyDocument"]["Statement"] == [{
        "Effect": "Allow", "Action": "s3:GetObject",
        "Resource": "${BuildAssetsBucket.Arn}/build-inputs/*",
    }]
    assert not role["Properties"].get("ManagedPolicyArns")
    for logical in ["RuntimeRole", "CallerPolicy", "SessionRole", "SourceBucketPolicy"]:
        assert "BuildAssets" not in json.dumps(resources[logical])
    endpoint_statements = resources["S3Endpoint"]["Properties"]["PolicyDocument"]["Statement"]
    assert endpoint_statements == [
        {
            "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
            "Resource": [
                "${SourceBucket.Arn}/skills/*",
                "${BuildAssetsBucket.Arn}/build-inputs/*",
                "arn:${AWS::Partition}:s3:::prod-${AWS::Region}-starport-layer-bucket/*",
            ],
        },
        {
            "Effect": "Allow", "Principal": "*", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
            "Resource": "SourceBucket.Arn",
        },
    ]
    assert template["Outputs"]["BuildAssetsBucketName"]["Value"] == "BuildAssetsBucket"
    assert template["Outputs"]["BuildAssetsRoleArn"]["Value"] == "BuildAssetsRole.Arn"


def test_stop_runtime_session_covers_runtime_and_endpoints():
    yaml = pytest.importorskip("yaml")
    template = yaml.load((ROOT / "infra/runtime.yaml").read_text(), Loader=yaml.BaseLoader)
    statements = template["Resources"]["InvokeTheRuntime"]["Properties"]["PolicyDocument"]["Statement"]
    stop = next(item for item in statements if "bedrock-agentcore:StopRuntimeSession" in item["Action"])
    assert "bedrock-agentcore:InvokeAgentRuntime" in stop["Action"]
    assert stop["Resource"] == ["Runtime.AgentRuntimeArn", "${Runtime.AgentRuntimeArn}/runtime-endpoint/*"]
    get = next(item for item in statements if item["Action"] == "bedrock-agentcore:GetAgentRuntime")
    assert get["Resource"] == "Runtime.AgentRuntimeArn"

"""Inventory exact stack resources first; deletion requires a saved plan and explicit flags."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess

from _common import aws, command, emit, optional_stack, outputs, run_main
from deploy import check_stack_ownership, owned_foundation


STORAGE_TYPES = {
    "SourceBucket": "AWS::S3::Bucket",
    "ResultsBucket": "AWS::S3::Bucket",
    "BuildAssetsBucket": "AWS::S3::Bucket",
    "ImageRepository": "AWS::ECR::Repository",
    "CallerPolicy": "AWS::IAM::ManagedPolicy",
}


def optional_aws(region, *args, missing):
    """Only explicit service not-found codes mean absence; never swallow denial."""
    try:
        return aws(region, *args)
    except subprocess.CalledProcessError as exc:
        match = re.search(r"An error occurred \(([^)]+)\)", exc.stderr or "")
        if match and match.group(1) in missing:
            return None
        raise


def stack_resources(region, stack_id):
    result = aws(region, "cloudformation", "list-stack-resources", "--stack-name", stack_id)
    return sorted(
        [{"logical_id": item["LogicalResourceId"], "type": item["ResourceType"],
         "physical_id": item.get("PhysicalResourceId", "")}
         for item in result["StackResourceSummaries"]
         if item.get("PhysicalResourceId") and item.get("ResourceStatus") != "DELETE_COMPLETE"],
        key=lambda item: item["logical_id"],
    )


def validate_stack_id(stack_id, name, region, account):
    fields = stack_id.split(":", 5)
    if (len(fields) != 6 or fields[0] != "arn" or fields[2:5] != ["cloudformation", region, account]
            or not fields[5].startswith(f"stack/{name}/") or not fields[5].split("/")[-1]):
        raise ValueError("Saved stack identity does not match the requested account, Region, and name.")


def present_stack(value):
    if value is None or value["StackStatus"] == "DELETE_COMPLETE":
        return None
    check_stack_ownership(value)
    if value["StackStatus"].endswith("_IN_PROGRESS") and value["StackStatus"] != "DELETE_IN_PROGRESS":
        raise ValueError("Wait for the active stack operation before planning cleanup.")
    return value


def read_bucket(region, name, stack_id):
    result = optional_aws(region, "s3api", "get-bucket-tagging", "--bucket", name, missing={"NoSuchBucket"})
    if result is None:
        return None
    if {"Key": "SampleStackId", "Value": stack_id} not in result.get("TagSet", []):
        raise ValueError(f"Refusing a bucket without the foundation's ownership tag: {name}")
    result = aws(region, "s3api", "list-object-versions", "--bucket", name)
    versions = [{"Key": item["Key"], "VersionId": item["VersionId"]}
                for kind in ["Versions", "DeleteMarkers"] for item in result.get(kind, [])]
    uploads = aws(region, "s3api", "list-multipart-uploads", "--bucket", name).get("Uploads", [])
    return {
        "name": name, "versions": sorted(versions, key=lambda item: (item["Key"], item["VersionId"])),
        "multipart": sorted([{"Key": item["Key"], "UploadId": item["UploadId"]} for item in uploads],
                            key=lambda item: (item["Key"], item["UploadId"])),
    }


def read_repository(region, name, stack_id):
    result = optional_aws(region, "ecr", "describe-repositories", "--repository-names", name,
                          missing={"RepositoryNotFoundException"})
    if result is None:
        return None, []
    repository = result["repositories"][0]
    if repository["repositoryName"] != name:
        raise ValueError("Unexpected repository identity.")
    tags = aws(region, "ecr", "list-tags-for-resource", "--resource-arn", repository["repositoryArn"])["tags"]
    if {"Key": "SampleStackId", "Value": stack_id} not in tags:
        raise ValueError("Refusing an ECR repository without the foundation's ownership tag.")
    images = aws(region, "ecr", "list-images", "--repository-name", name).get("imageIds", [])
    return name, sorted(images, key=lambda image: (image["imageDigest"], image.get("imageTag", "")))


def resource_names(resources):
    names = {}
    for item in resources:
        logical = item["logical_id"]
        if logical in STORAGE_TYPES:
            if item["type"] != STORAGE_TYPES[logical]:
                raise ValueError(f"Unexpected stack resource type: {logical}")
            names[logical] = item["physical_id"]
    return names


def normalize_saved(saved):
    """Recover the original v1 plan using its recorded physical identities."""
    if saved.get("version") == 2:
        return saved
    if saved.get("version") != 1:
        raise ValueError("Unsupported cleanup inventory version.")
    validate_stack_id(saved["foundation_stack_id"], saved["stack"], saved["region"], saved["account"])
    result = dict(saved)
    known = saved["foundation_resources"]
    physical = {item["logical_id"]: item["physical_id"] for item in known}
    runtime_arn = next((item["physical_id"] for item in saved["runtime_resources"]
                        if item["logical_id"] == "Runtime" and item["physical_id"].startswith("arn:")
                        and ":bedrock-agentcore:" in item["physical_id"]), None)
    if saved["log_groups"] and not runtime_arn:
        raise ValueError("Legacy inventory lacks the runtime ARN needed to verify its log scope.")
    partition = saved["foundation_stack_id"].split(":")[1]
    if runtime_arn and not runtime_arn.startswith(
            f"arn:{partition}:bedrock-agentcore:{saved['region']}:{saved['account']}:runtime/"):
        raise ValueError("Legacy runtime identity does not match its account and Region.")
    bindings = {}
    if physical.get("SessionRole"):
        bindings["SessionRoleName"] = physical["SessionRole"]
    if physical.get("RuntimeRole"):
        bindings["RuntimeRoleArn"] = f"arn:{partition}:iam::{saved['account']}:role/{physical['RuntimeRole']}"
    if runtime_arn:
        bindings["RuntimeName"] = runtime_arn.split("/")[-1].split("-", 1)[0]
    result.update({
        "version": 2, "legacy_digest_inventory": True,
        "ownership_resources": known, "resource_names": resource_names(known),
        "foundation_bindings": bindings, "runtime_arn": runtime_arn,
        "foundation_present": True, "runtime_present": bool(saved["runtime_stack_id"]),
        # V1 approved image digests, which delete all tags for those digests.
        # V2 additionally records tags so changes to them can also be detected.
        "image_ids": [],
    })
    return result


def inventory(args, saved=None):
    """Discover remaining resources by original StackId, even after CFN deletion."""
    account = aws(args.region, "sts", "get-caller-identity")["Account"]
    if saved is not None:
        saved = normalize_saved(saved)
        if (saved["stack"], saved["region"], saved["account"]) != (args.stack, args.region, account):
            raise ValueError("Saved inventory does not match the requested stack, Region, and caller account.")
        foundation_id = saved["foundation_stack_id"]
        validate_stack_id(foundation_id, args.stack, args.region, account)
        runtime_id = saved["runtime_stack_id"]
        if runtime_id:
            validate_stack_id(runtime_id, args.stack + "-runtime", args.region, account)
        foundation = present_stack(optional_stack(args.region, foundation_id))
        # Use the original ARN, never a potentially recreated stack with the same name.
        runtime = present_stack(optional_stack(args.region, runtime_id)) if runtime_id else None
        known = saved["ownership_resources"]
        names = resource_names(known)
        if names != saved["resource_names"]:
            raise ValueError("Saved resource names do not match its ownership inventory.")
    else:
        foundation, _ = owned_foundation(args)
        foundation = present_stack(foundation)
        if foundation is None:
            raise ValueError("A deleted foundation requires a saved inventory and --resume or --refresh-from.")
        foundation_id = foundation["StackId"]
        validate_stack_id(foundation_id, args.stack, args.region, account)
        runtime = present_stack(optional_stack(args.region, args.stack + "-runtime"))
        runtime_id = runtime["StackId"] if runtime else None
        if runtime_id:
            validate_stack_id(runtime_id, args.stack + "-runtime", args.region, account)
        known = stack_resources(args.region, foundation_id)
        names = resource_names(known)
    resources = (stack_resources(args.region, foundation_id) if saved is not None else known) if foundation else []
    runtime_resources = stack_resources(args.region, runtime_id) if runtime else []
    if ((foundation and foundation["StackId"] != foundation_id)
            or (runtime and runtime["StackId"] != runtime_id)):
        raise ValueError("Stack identity changed since planning.")
    # Outputs are optional for failed creates. Physical resource records are the
    # primary source; an output is only checked if both values exist.
    values = outputs(foundation) if foundation else {}
    for logical, output in [("SourceBucket", "SourceBucketName"), ("ResultsBucket", "ResultsBucketName"),
                            ("BuildAssetsBucket", "BuildAssetsBucketName"),
                            ("ImageRepository", "RepositoryName"), ("CallerPolicy", "CallerPolicyArn")]:
        if logical in names and output in values and names[logical] != values[output]:
            raise ValueError(f"Stack output is inconsistent with its recorded resource: {logical}")
    bindings = dict(saved.get("foundation_bindings", {})) if saved else {}
    physical = {item["logical_id"]: item["physical_id"] for item in known}
    parameters = {item["ParameterKey"]: item["ParameterValue"] for item in (foundation or {}).get("Parameters", [])}
    if parameters.get("RuntimeName"):
        bindings["RuntimeName"] = parameters["RuntimeName"]
    if physical.get("SessionRole"):
        bindings["SessionRoleName"] = physical["SessionRole"]
    if physical.get("RuntimeRole"):
        partition = foundation_id.split(":")[1]
        bindings["RuntimeRoleArn"] = f"arn:{partition}:iam::{account}:role/{physical['RuntimeRole']}"
    bindings.update({key: values[key] for key in ["RuntimeName", "RuntimeRoleArn", "SessionRoleName"] if key in values})
    if runtime:
        required_bindings = {"RuntimeName", "RuntimeRoleArn", "SessionRoleName"}
        if not required_bindings <= bindings.keys() or any(not bindings[key] for key in required_bindings):
            raise ValueError("Cannot establish runtime ownership: foundation role bindings are incomplete.")
        runtime_parameters = {item["ParameterKey"]: item["ParameterValue"] for item in runtime.get("Parameters", [])}
        if any(runtime_parameters.get(key) != value for key, value in bindings.items()):
            raise ValueError("The runtime stack belongs to another foundation.")
    buckets = []
    for logical in ["SourceBucket", "ResultsBucket", "BuildAssetsBucket"]:
        if logical in names:
            bucket = read_bucket(args.region, names[logical], foundation_id)
            if bucket is not None:
                buckets.append(bucket)
    repository, images = (read_repository(args.region, names["ImageRepository"], foundation_id)
                          if "ImageRepository" in names else (None, []))
    policy = names.get("CallerPolicy")
    entities = (optional_aws(args.region, "iam", "list-entities-for-policy", "--policy-arn", policy,
                            missing={"NoSuchEntity"}) if policy else None)
    attachments = {kind: sorted(item[field] for item in (entities or {}).get(collection, []))
                   for kind, collection, field in [("roles", "PolicyRoles", "RoleName"),
                                                    ("users", "PolicyUsers", "UserName"),
                                                    ("groups", "PolicyGroups", "GroupName")]}
    physical_runtime_arn = next((item["physical_id"] for item in runtime_resources
                                 if item["logical_id"] == "Runtime"
                                 and item["type"] == "AWS::BedrockAgentCore::Runtime"
                                 and item["physical_id"].startswith("arn:")), None)
    runtime_arns = {value for value in [
        outputs(runtime).get("RuntimeArn") if runtime else None,
        (saved or {}).get("runtime_arn"), physical_runtime_arn,
    ] if value}
    if len(runtime_arns) > 1:
        raise ValueError("Runtime ARN differs between the stack, physical resource, and saved inventory.")
    runtime_arn = next(iter(runtime_arns), None)
    if runtime_arn:
        expected = f"arn:{foundation_id.split(':')[1]}:bedrock-agentcore:{args.region}:{account}:runtime/"
        if not runtime_arn.startswith(expected) or not re.fullmatch(r"[A-Za-z0-9_-]+", runtime_arn[len(expected):]):
            raise ValueError("Runtime ARN does not match the expected account and Region.")
    logs = []
    if runtime_arn:
        prefix = "/aws/bedrock-agentcore/runtimes/" + runtime_arn.split("/")[-1]
        groups = aws(args.region, "logs", "describe-log-groups", "--log-group-name-prefix", prefix).get("logGroups", [])
        logs = sorted(group["logGroupName"] for group in groups
                      if group["logGroupName"] == prefix or group["logGroupName"].startswith(prefix + "-"))
    return {
        "version": 2, "stack": args.stack, "region": args.region, "account": account,
        "foundation_stack_id": foundation_id, "runtime_stack_id": runtime_id,
        "foundation_present": bool(foundation), "runtime_present": bool(runtime),
        "foundation_resources": resources, "runtime_resources": runtime_resources,
        "ownership_resources": known, "resource_names": names, "foundation_bindings": bindings,
        "runtime_arn": runtime_arn, "buckets": buckets, "repository": repository,
        "image_digests": sorted({item["imageDigest"] for item in images}), "image_ids": images,
        "caller_policy_arn": policy if entities is not None else None, "caller_policy_attachments": attachments,
        "log_groups": logs,
        "excludes": ["CMA agents and sessions (remove with the application controller before cleanup)",
                     "local assets and reports", "resources not owned by these stacks"],
    }


def assert_approved_subset(current, saved):
    """Allow absence after partial deletion, but refuse every newly found target."""
    saved = normalize_saved(saved)
    legacy = saved.get("legacy_digest_inventory", False)
    for key in ["stack", "region", "account", "foundation_stack_id", "runtime_stack_id",
                "ownership_resources", "resource_names", "runtime_arn"]:
        if current[key] != saved[key]:
            raise ValueError(f"Cleanup identity changed: {key}. Generate and review a new inventory.")
    if (any(current["foundation_bindings"].get(key) != value for key, value in saved["foundation_bindings"].items())
            or not legacy and current["foundation_bindings"] != saved["foundation_bindings"]):
        raise ValueError("Cleanup foundation bindings changed. Generate and review a new inventory.")

    def subset(actual, approved):
        return {json.dumps(item, sort_keys=True) for item in actual} <= {
            json.dumps(item, sort_keys=True) for item in approved}

    for key in ["foundation_resources", "runtime_resources", "image_ids", "image_digests", "log_groups"]:
        if key == "image_ids" and legacy:
            continue
        if not subset(current[key], saved[key]):
            raise ValueError(f"New {key} detected. Generate and review a new inventory before deletion.")
    for key in ["foundation_present", "runtime_present"]:
        if current[key] and not saved[key]:
            raise ValueError("A previously absent stack is present. Generate and review a new inventory.")
    for key in ["repository", "caller_policy_arn"]:
        if current[key] is not None and current[key] != saved[key]:
            raise ValueError(f"New {key} detected. Generate and review a new inventory.")
    approved_buckets = {bucket["name"]: bucket for bucket in saved["buckets"]}
    for bucket in current["buckets"]:
        approved = approved_buckets.get(bucket["name"])
        if approved is None or any(not subset(bucket[key], approved[key]) for key in ["versions", "multipart"]):
            raise ValueError("New bucket objects/uploads detected. Generate and review a new inventory.")
    for kind in ["roles", "users", "groups"]:
        if not set(current["caller_policy_attachments"][kind]) <= set(saved["caller_policy_attachments"][kind]):
            raise ValueError("New caller policy attachments detected. Generate and review a new inventory.")


def batches(values, size):
    for index in range(0, len(values), size):
        yield values[index:index + size]


def delete_stack(region, stack_id):
    current = present_stack(optional_stack(region, stack_id))
    if current is None:
        return
    if current["StackId"] != stack_id:
        raise ValueError("Refusing to delete a different stack identity.")
    if current["StackStatus"] != "DELETE_IN_PROGRESS":
        command(["aws", "--region", region, "--no-cli-pager", "cloudformation", "delete-stack", "--stack-name", stack_id])
    command(["aws", "--region", region, "--no-cli-pager", "cloudformation", "wait", "stack-delete-complete", "--stack-name", stack_id])


def execute(plan):
    region = plan["region"]
    if plan["runtime_present"]:
        delete_stack(region, plan["runtime_stack_id"])
    # Delete only the versions and uploads approved in the saved inventory.
    # Concurrent new writes make bucket/repository deletion fail rather than
    # silently extending the deletion scope.
    for bucket in plan["buckets"]:
        for upload in bucket["multipart"]:
            optional_aws(region, "s3api", "abort-multipart-upload", "--bucket", bucket["name"],
                         "--key", upload["Key"], "--upload-id", upload["UploadId"],
                         missing={"NoSuchUpload", "NoSuchBucket"})
        for objects in batches(bucket["versions"], 1000):
            result = optional_aws(region, "s3api", "delete-objects", "--bucket", bucket["name"],
                                  "--delete", json.dumps({"Objects": objects, "Quiet": True}),
                                  missing={"NoSuchBucket"})
            if result and result.get("Errors"):
                raise ValueError(f"S3 refused deletion: {result['Errors']}")
    for digests in batches(plan["image_digests"], 100):
        result = optional_aws(region, "ecr", "batch-delete-image", "--repository-name", plan["repository"],
                              "--image-ids", json.dumps([{"imageDigest": digest} for digest in digests]),
                              missing={"RepositoryNotFoundException"})
        if result and any(item.get("failureCode") != "ImageNotFound" for item in result.get("failures", [])):
            raise ValueError(f"ECR refused deletion: {result['failures']}")
    for name in plan["log_groups"]:
        optional_aws(region, "logs", "delete-log-group", "--log-group-name", name,
                     missing={"ResourceNotFoundException"})
    # External attachments are explicitly listed in the reviewed plan. Detach
    # only this stack-owned policy so IAM can delete it with the foundation.
    for kind, entity in [("roles", "role"), ("users", "user"), ("groups", "group")]:
        for name in plan["caller_policy_attachments"][kind]:
            optional_aws(region, "iam", f"detach-{entity}-policy", f"--{entity}-name", name,
                         "--policy-arn", plan["caller_policy_arn"], missing={"NoSuchEntity"})
    # The template retains storage so accidental CFN deletion preserves data.
    # Remove its bucket policies first, then delete the now-empty retained stores.
    if plan["foundation_present"]:
        delete_stack(region, plan["foundation_stack_id"])
    for bucket in plan["buckets"]:
        remaining = read_bucket(region, bucket["name"], plan["foundation_stack_id"])
        if remaining is None:
            continue
        if remaining["versions"] or remaining["multipart"]:
            raise ValueError("Bucket changed during cleanup. Refresh and review the saved inventory.")
        optional_aws(region, "s3api", "delete-bucket", "--bucket", bucket["name"], missing={"NoSuchBucket"})
    if plan["repository"]:
        name, images = read_repository(region, plan["repository"], plan["foundation_stack_id"])
        if images:
            raise ValueError("Repository changed during cleanup. Refresh and review the saved inventory.")
        if name:
            optional_aws(region, "ecr", "delete-repository", "--repository-name", name,
                         missing={"RepositoryNotFoundException"})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stack", required=True)
    parser.add_argument("--region", default=os.environ.get("AWS_REGION"), required=not os.environ.get("AWS_REGION"))
    parser.add_argument("--inventory", type=Path, required=True, help="Plan JSON to create, or the exact plan to execute.")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--confirm-stack", help="Required with --execute; must exactly equal --stack.")
    parser.add_argument("--resume", action="store_true",
                        help="Resume the saved plan; only its remaining subset may be deleted.")
    parser.add_argument("--refresh-from", type=Path,
                        help="Create a NEW inventory from an old plan's owned resources, including retained storage.")
    args = parser.parse_args()
    if args.execute and args.confirm_stack != args.stack:
        parser.error("Deletion requires --execute --confirm-stack EXACT_STACK_NAME.")
    if args.execute and not args.inventory.is_file():
        parser.error("Generate and review --inventory before executing it.")
    if args.resume and not args.execute:
        parser.error("--resume requires --execute and --confirm-stack.")
    if args.refresh_from and args.execute:
        parser.error("--refresh-from creates a plan; review it before a separate --execute.")
    if not args.execute:
        if args.inventory.exists():
            raise ValueError("The inventory file already exists. Use a new file to preserve the previous plan.")
        saved = json.loads(args.refresh_from.read_text()) if args.refresh_from else None
        plan = inventory(args, saved)
        emit(plan, args.inventory)
        return
    saved = json.loads(args.inventory.read_text())
    plan = inventory(args, saved)
    if args.resume:
        assert_approved_subset(plan, saved)
    elif saved != plan:
        raise ValueError("Inventory changed. Use --resume only for partial deletion, or generate and review a new plan.")
    emit({"deleting": plan})
    execute(plan)
    emit({"deleted": True, "inventory": str(args.inventory.resolve()), "stack": args.stack})


if __name__ == "__main__":
    run_main(main)
